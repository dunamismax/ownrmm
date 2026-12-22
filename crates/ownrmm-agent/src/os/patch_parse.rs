//! Pure conversions of what the Windows Update Agent and the registry return (`docs/spec/patching.md`, `WU-37`;
//! `P3.1b`). Compiled on every system, so that they are tested on every system.
#![cfg_attr(not(windows), allow(dead_code))]

use ownrmm_proto::json::MAX_INT;

/// Days from 1899-12-30, where an OLE `DATE` begins, to 1970-01-01.
const OLE_EPOCH_DAYS: f64 = 25_569.0;
const DAY_MS: f64 = 86_400_000.0;

/// An OLE `DATE` in UTC as milliseconds since 1970. `None` before 1970, after 2^53 − 1, or for no number.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "the range is checked first, and a DATE is a floating-point number"
)]
pub fn ole_date_to_unix_ms(days: f64) -> Option<u64> {
    let ms = ((days - OLE_EPOCH_DAYS) * DAY_MS).round();
    (ms.is_finite() && ms >= 0.0 && ms <= MAX_INT as f64).then_some(ms as u64)
}

/// A `DECIMAL` as a whole number, from its sign and scale, its high 32 bits and its low 64. `None` if it is negative,
/// has decimals or is too large.
#[must_use]
pub const fn decimal_to_u64(sign_and_scale: u16, high: u32, low: u64) -> Option<u64> {
    if sign_and_scale == 0 && high == 0 { Some(low) } else { None }
}

/// The text of a `REG_SZ`, up to its first NUL.
#[must_use]
pub fn registry_text(bytes: &[u8]) -> String {
    let units: Vec<u16> =
        bytes.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).take_while(|unit| *unit != 0).collect();
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wu_37_an_ole_date_is_read_or_refused() {
        // 2026-12-22 is 46,378 days after 1899-12-30, and 1,797,897,600 seconds after 1970.
        assert_eq!(ole_date_to_unix_ms(46_378.0), Some(1_797_897_600_000));
        assert_eq!(ole_date_to_unix_ms(46_378.5), Some(1_797_940_800_000));
        assert_eq!(ole_date_to_unix_ms(25_569.0), Some(0));
        for bad in [0.0, 25_568.9, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e300] {
            assert_eq!(ole_date_to_unix_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn wu_37_a_decimal_is_a_whole_number_or_nothing() {
        // What a definition update reported in the lab.
        assert_eq!(decimal_to_u64(0, 0, 1_594_518_896), Some(1_594_518_896));
        assert_eq!(decimal_to_u64(0x8000, 0, 5), None, "negative");
        assert_eq!(decimal_to_u64(0x0002, 0, 5), None, "with decimals");
        assert_eq!(decimal_to_u64(0, 1, 5), None, "over 64 bits");
    }

    #[test]
    fn wu_37_registry_text_ends_at_its_nul() {
        let bytes: Vec<u8> = "2026-12-29T00:00:00Z\0x".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(registry_text(&bytes), "2026-12-29T00:00:00Z");
        assert_eq!(registry_text(&[0x41]), "", "half a character is none");
        assert_eq!(registry_text(&[]), "");
    }
}
