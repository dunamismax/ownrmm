//! An ES256 signature as WebAuthn sends it: an ASN.1 `Ecdsa-Sig-Value` in DER, read strictly (OA-57).

use std::fmt;

use super::Reason;

/// The order of P-256's group, big-endian. `r` and `s` are each from 1 to one less than it.
const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa,
    0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
/// ASN.1's tag for a `SEQUENCE`, and for an `INTEGER`.
const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;

/// The two integers of an ES256 signature, each from 1 to `n − 1`.
///
/// Reading one proves nothing about what it signs: the verifier checks it, with a library, against a key
/// and a message. What is settled here is the encoding, so that no library's own reading of DER decides
/// what the server accepts (OA-86).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EcdsaSignature {
    r: [u8; 32],
    s: [u8; 32],
}

impl fmt::Debug for EcdsaSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EcdsaSignature")
    }
}

impl EcdsaSignature {
    /// Reads `SEQUENCE { r INTEGER, s INTEGER }` (RFC 3279, section 2.2.3) as DER: one encoding of each
    /// length, the shortest encoding of each integer, and nothing after the sequence.
    ///
    /// Either of the two valid `s` values is read: WebAuthn does not ask for the lower one.
    ///
    /// # Errors
    ///
    /// [`Reason::Signature`] for anything else: the 64 raw bytes that COSE itself uses, a length in the
    /// long form, an integer with a leading zero byte it does not need or with its sign bit set, a byte
    /// after the signature, and `r` or `s` of zero or of the group's order or more.
    pub fn read(bytes: &[u8]) -> Result<Self, Reason> {
        Self::parse(bytes).ok_or(Reason::Signature)
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        // Two integers of at most 33 bytes each, with two bytes of head each, are at most 70 bytes: the
        // sequence's length always fits the short form, so the long form is never the shortest.
        let [SEQUENCE, length, body @ ..] = bytes else { return None };
        if *length >= 0x80 || usize::from(*length) != body.len() {
            return None;
        }
        let (r, rest) = integer(body)?;
        let (s, rest) = integer(rest)?;
        rest.is_empty().then_some(Self { r, s })
    }

    /// `r`, big-endian, as 32 bytes.
    #[must_use]
    pub fn r(&self) -> &[u8; 32] {
        &self.r
    }

    /// `s`, big-endian, as 32 bytes.
    #[must_use]
    pub fn s(&self) -> &[u8; 32] {
        &self.s
    }

    /// The signature in DER. A signature has exactly one encoding, so for one that
    /// [`EcdsaSignature::read`] returned these are the bytes it read.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(70);
        for value in [&self.r, &self.s] {
            let significant =
                value.iter().position(|byte| *byte != 0).map_or(&[][..], |at| value.get(at..).unwrap_or_default());
            // A value whose first bit is set takes a zero byte in front, or it would read as negative.
            let pad = significant.first().is_none_or(|first| first & 0x80 != 0);
            let length = significant.len().saturating_add(usize::from(pad));
            body.push(INTEGER);
            body.push(u8::try_from(length).unwrap_or(u8::MAX));
            if pad {
                body.push(0);
            }
            body.extend_from_slice(significant);
        }
        let mut out = vec![SEQUENCE, u8::try_from(body.len()).unwrap_or(u8::MAX)];
        out.extend_from_slice(&body);
        out
    }
}

/// Reads one `INTEGER` from 1 to `n − 1` at the start of `bytes`, and returns it with what follows.
fn integer(bytes: &[u8]) -> Option<([u8; 32], &[u8])> {
    let [INTEGER, length, rest @ ..] = bytes else { return None };
    let (content, rest) = rest.split_at_checked(usize::from(*length))?;
    let magnitude = match content {
        // No bytes at all is not an integer.
        [] => return None,
        // A zero byte in front is there only to keep the sign bit clear.
        [0, next, ..] if next & 0x80 == 0 => return None,
        [0, magnitude @ ..] => magnitude,
        // The sign bit is set: a negative number.
        [first, ..] if first & 0x80 != 0 => return None,
        magnitude => magnitude,
    };
    let mut value = [0; 32];
    let start = value.len().checked_sub(magnitude.len())?;
    value.get_mut(start..)?.copy_from_slice(magnitude);
    (value != [0; 32] && value < P256_ORDER).then_some((value, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for value in [r, s] {
            body.push(INTEGER);
            body.push(u8::try_from(value.len()).expect("short"));
            body.extend_from_slice(value);
        }
        let mut out = vec![SEQUENCE, u8::try_from(body.len()).expect("short")];
        out.extend_from_slice(&body);
        out
    }

    fn word(last: u8) -> [u8; 32] {
        let mut value = [0; 32];
        value[31] = last;
        value
    }

    #[test]
    fn oa_57_a_der_signature_is_read_and_has_one_encoding() {
        let read = EcdsaSignature::read(&der(&[1], &[2])).expect("read");
        assert_eq!((read.r(), read.s()), (&word(1), &word(2)));
        assert_eq!(read.to_der(), der(&[1], &[2]));

        // The largest values: n - 1 takes a zero byte in front, and both `s` values of a signature are
        // read, the higher one included.
        let mut below = P256_ORDER;
        below[31] -= 1;
        let mut padded = vec![0];
        padded.extend_from_slice(&below);
        let bytes = der(&padded, &padded);
        assert_eq!(bytes.len(), 72);
        let read = EcdsaSignature::read(&bytes).expect("read");
        assert_eq!((read.r(), read.s()), (&below, &below));
        assert_eq!(read.to_der(), bytes);

        // 0x7f.. needs no zero byte, and 0x80 needs one.
        let read = EcdsaSignature::read(&der(&[0x7f; 32], &[0x00, 0x80])).expect("read");
        assert_eq!(read.r(), &[0x7f; 32]);
        assert_eq!(read.s(), &word(0x80));
        assert_eq!(read.to_der(), der(&[0x7f; 32], &[0x00, 0x80]));
    }

    #[test]
    fn oa_57_everything_else_is_refused() {
        let mut order = vec![0];
        order.extend_from_slice(&P256_ORDER);
        let mut above = order.clone();
        above[32] += 1;
        let good = der(&[1], &[2]);
        let mut trailing = good.clone();
        trailing.push(0);
        let mut trailing_inside = der(&[1], &[2, 0]);
        trailing_inside[6] = 1;
        let mut long_form = vec![SEQUENCE, 0x81, 6];
        long_form.extend_from_slice(&good[2..]);
        let mut wrong_length = good.clone();
        wrong_length[1] += 1;
        let mut short_length = good.clone();
        short_length[1] -= 1;
        let long_integer_length = [SEQUENCE, 7, INTEGER, 0x81, 1, 1, INTEGER, 1, 2];
        for refused in [
            // The raw form of COSE: 64 bytes that are not DER.
            &[0x11; 64][..],
            // Zero, the group's order, and more.
            &der(&[0], &[1]),
            &der(&[1], &[0]),
            &der(&order, &[1]),
            &der(&[1], &order),
            &der(&above, &[1]),
            &der(&[0xff; 33], &[1]),
            // A zero byte that is not needed, in each integer; an empty integer; a negative one.
            &der(&[0, 1], &[1]),
            &der(&[1], &[0, 0x7f]),
            &der(&[0, 0], &[1]),
            &der(&[], &[1]),
            &der(&[1], &[]),
            &der(&[0x80], &[1]),
            &der(&[1], &[0xff; 32]),
            // More than 33 bytes.
            &der(&[0x01; 34], &[1]),
            // Something after the signature, inside the sequence and after it.
            &trailing,
            &trailing_inside,
            // Lengths: the long form, one that is not the body's, and an integer's in the long form.
            &long_form,
            &wrong_length,
            &short_length,
            &long_integer_length,
            // Not a sequence of two integers.
            &[],
            &[SEQUENCE],
            &[SEQUENCE, 0],
            &[SEQUENCE, 3, INTEGER, 1, 1],
            &[0x31, 6, INTEGER, 1, 1, INTEGER, 1, 2],
            &[SEQUENCE, 6, 0x03, 1, 1, INTEGER, 1, 2],
            &[SEQUENCE, 9, INTEGER, 1, 1, INTEGER, 1, 2, INTEGER, 1, 3],
        ] {
            assert_eq!(EcdsaSignature::read(refused), Err(Reason::Signature), "{refused:02x?}");
        }
    }

    #[test]
    fn pr_144_a_signatures_debug_output_shows_nothing_of_it() {
        let read = EcdsaSignature::read(&der(&[0x2b], &[0x4d])).expect("read");
        assert_eq!(format!("{read:?}"), "EcdsaSignature");
    }
}
