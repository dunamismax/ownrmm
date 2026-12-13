//! CBOR, read as strictly as OA-64 says.
//!
//! Definite lengths and the shortest form of every length and integer; no eight-byte argument, no tag, no
//! floating-point value and no simple value but `false` and `true`; text that is UTF-8; map keys that are
//! integers or text, none twice; and at most four levels of arrays and maps. Everything else is refused, and
//! the caller says with which reason: the same fault is `encoding` in an attestation object and `key` in a
//! credential public key (OA-63).
//!
//! The reader borrows from its input and allocates no more than one small entry for each item it reads, so
//! what it holds is bounded by the size of what it was given.

use std::collections::BTreeSet;

/// The most arrays and maps one inside another (OA-64; CTAP, section 8). A fifth is refused, even an empty
/// one.
const MAX_LEVELS: u8 = 4;

/// The bytes are not CBOR as OA-64 has it. It says nothing about the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

/// The key of a map's entry: an integer or text, and nothing else (OA-64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key<'a> {
    Int(i64),
    Text(&'a str),
}

/// One entry of a map, with its key as it was encoded: the canonical order compares those bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry<'a> {
    pub(crate) key: Key<'a>,
    pub(crate) encoded_key: &'a [u8],
    pub(crate) value: Item<'a>,
}

/// One CBOR item. An integer is within ±2^32, because no eight-byte argument is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Item<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Item<'a>>),
    Map(Vec<Entry<'a>>),
    Bool(bool),
}

/// Reads the one item at the start of `bytes`, and returns it with the bytes after it.
pub(crate) fn read_one(bytes: &[u8]) -> Result<(Item<'_>, &[u8]), Malformed> {
    let mut reader = Reader { rest: bytes };
    let item = reader.item(0)?;
    Ok((item, reader.rest))
}

/// Reads `bytes` as exactly one item, with nothing after it.
pub(crate) fn read_whole(bytes: &[u8]) -> Result<Item<'_>, Malformed> {
    match read_one(bytes)? {
        (item, []) => Ok(item),
        _ => Err(Malformed),
    }
}

/// Whether a map's keys are in CTAP's canonical order (CTAP, section 8): the lower major type first, then
/// the shorter key, then byte by byte. The keys are already known to differ.
pub(crate) fn in_canonical_order(entries: &[Entry<'_>]) -> bool {
    entries.windows(2).all(|pair| {
        let [before, after] = pair else { return true };
        let (before, after) = (before.encoded_key, after.encoded_key);
        let major = |encoded: &[u8]| encoded.first().map_or(0, |first| first >> 5);
        if major(before) != major(after) {
            return major(before) < major(after);
        }
        before.len() < after.len() || (before.len() == after.len() && before < after)
    })
}

/// The value a map holds for a key, if it has that key.
pub(crate) fn value_of<'e, 'a>(entries: &'e [Entry<'a>], key: Key<'_>) -> Option<&'e Item<'a>> {
    entries.iter().find(|entry| entry.key == key).map(|entry| &entry.value)
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], Malformed> {
        if count > self.rest.len() {
            return Err(Malformed);
        }
        let (taken, rest) = self.rest.split_at(count);
        self.rest = rest;
        Ok(taken)
    }

    /// The first byte of an item's head and the argument it carries, in its shortest form.
    fn head(&mut self) -> Result<(u8, u32), Malformed> {
        let &[first] = self.take(1)? else { return Err(Malformed) };
        let argument = match first & 0x1f {
            info @ 0..=23 => u32::from(info),
            24 => match *self.take(1)? {
                [byte] if byte >= 24 => u32::from(byte),
                _ => return Err(Malformed),
            },
            25 => match *self.take(2)? {
                [high, low] if high != 0 => u32::from(u16::from_be_bytes([high, low])),
                _ => return Err(Malformed),
            },
            26 => match *self.take(4)? {
                [a, b, c, d] if a != 0 || b != 0 => u32::from_be_bytes([a, b, c, d]),
                _ => return Err(Malformed),
            },
            // An eight-byte argument, a reserved value or an indefinite length.
            _ => return Err(Malformed),
        };
        Ok((first, argument))
    }

    /// Reads one item that is inside `inside` arrays and maps.
    fn item(&mut self, inside: u8) -> Result<Item<'a>, Malformed> {
        let (first, argument) = self.head()?;
        let length = usize::try_from(argument).map_err(|_| Malformed)?;
        match first >> 5 {
            0 => Ok(Item::Int(i64::from(argument))),
            1 => Ok(Item::Int(-1 - i64::from(argument))),
            2 => Ok(Item::Bytes(self.take(length)?)),
            3 => std::str::from_utf8(self.take(length)?).map(Item::Text).map_err(|_| Malformed),
            4 => {
                // Every item is at least one byte, so a count the input cannot hold is refused before
                // anything is read for it.
                if inside >= MAX_LEVELS || length > self.rest.len() {
                    return Err(Malformed);
                }
                let mut items = Vec::new();
                for _ in 0..length {
                    items.push(self.item(inside.saturating_add(1))?);
                }
                Ok(Item::Array(items))
            }
            5 => {
                if inside >= MAX_LEVELS || length > self.rest.len() / 2 {
                    return Err(Malformed);
                }
                let mut entries = Vec::new();
                let mut seen = BTreeSet::new();
                for _ in 0..length {
                    let before = self.rest;
                    let key = match self.item(inside.saturating_add(1))? {
                        Item::Int(number) => Key::Int(number),
                        Item::Text(text) => Key::Text(text),
                        _ => return Err(Malformed),
                    };
                    let key_bytes = before.len().checked_sub(self.rest.len()).ok_or(Malformed)?;
                    let encoded_key = before.get(..key_bytes).ok_or(Malformed)?;
                    // Every head is in its shortest form, so two keys are equal exactly when their bytes
                    // are.
                    if !seen.insert(encoded_key) {
                        return Err(Malformed);
                    }
                    let value = self.item(inside.saturating_add(1))?;
                    entries.push(Entry { key, encoded_key, value });
                }
                Ok(Item::Map(entries))
            }
            7 if first == 0xf4 => Ok(Item::Bool(false)),
            7 if first == 0xf5 => Ok(Item::Bool(true)),
            // A tag, a floating-point value, `null`, `undefined` and every other simple value.
            _ => Err(Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole(bytes: &[u8]) -> Result<Item<'_>, Malformed> {
        read_whole(bytes)
    }

    #[test]
    fn oa_64_integers_strings_and_booleans_are_read() {
        assert_eq!(whole(&[0x00]), Ok(Item::Int(0)));
        assert_eq!(whole(&[0x17]), Ok(Item::Int(23)));
        assert_eq!(whole(&[0x18, 0x18]), Ok(Item::Int(24)));
        assert_eq!(whole(&[0x19, 0x01, 0x00]), Ok(Item::Int(256)));
        assert_eq!(whole(&[0x1a, 0x00, 0x01, 0x00, 0x00]), Ok(Item::Int(65_536)));
        assert_eq!(whole(&[0x1a, 0xff, 0xff, 0xff, 0xff]), Ok(Item::Int(4_294_967_295)));
        assert_eq!(whole(&[0x20]), Ok(Item::Int(-1)));
        assert_eq!(whole(&[0x26]), Ok(Item::Int(-7)));
        assert_eq!(whole(&[0x39, 0x01, 0x00]), Ok(Item::Int(-257)));
        assert_eq!(whole(&[0x3a, 0xff, 0xff, 0xff, 0xff]), Ok(Item::Int(-4_294_967_296)));
        assert_eq!(whole(&[0x43, 1, 0, 1]), Ok(Item::Bytes(&[1, 0, 1])));
        assert_eq!(whole(&[0x40]), Ok(Item::Bytes(&[])));
        assert_eq!(whole(&[0x63, b'f', b'm', b't']), Ok(Item::Text("fmt")));
        assert_eq!(whole(&[0xf4]), Ok(Item::Bool(false)));
        assert_eq!(whole(&[0xf5]), Ok(Item::Bool(true)));
        assert_eq!(whole(&[0x82, 0x01, 0x20]), Ok(Item::Array(vec![Item::Int(1), Item::Int(-1)])));
    }

    #[test]
    fn oa_64_a_head_that_is_not_the_shortest_is_refused() {
        // 23 in one extra byte, 255 in two, 65,535 in four, and each in a length.
        for bytes in [
            &[0x18, 0x17][..],
            &[0x19, 0x00, 0xff],
            &[0x1a, 0x00, 0x00, 0xff, 0xff],
            &[0x38, 0x17],
            &[0x58, 0x01, 0xaa],
            &[0x79, 0x00, 0x01, b'a'],
            &[0x98, 0x01, 0x00],
            &[0xb8, 0x01, 0x00, 0x00],
        ] {
            assert_eq!(whole(bytes), Err(Malformed), "{bytes:02x?}");
        }
    }

    #[test]
    fn oa_64_what_the_server_never_reads_is_refused() {
        for bytes in [
            // An eight-byte argument, for an integer and for a length.
            &[0x1b, 0, 0, 0, 1, 0, 0, 0, 0][..],
            &[0x3b, 0, 0, 0, 1, 0, 0, 0, 0],
            &[0x5b, 0, 0, 0, 0, 0, 0, 0, 0],
            // Indefinite lengths: bytes, text, an array, a map, and a break by itself.
            &[0x5f, 0x41, 0x00, 0xff],
            &[0x7f, 0x61, b'a', 0xff],
            &[0x9f, 0x01, 0xff],
            &[0xbf, 0x01, 0x02, 0xff],
            &[0xff],
            // Reserved arguments.
            &[0x1c],
            &[0x1d],
            &[0x1e],
            // A tag, with what it tags.
            &[0xc0, 0x00],
            &[0xd8, 0x18, 0x00],
            // Floating point: half, single and double precision.
            &[0xf9, 0x3c, 0x00],
            &[0xfa, 0x3f, 0x80, 0x00, 0x00],
            &[0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0],
            // `null`, `undefined` and simple values.
            &[0xf6],
            &[0xf7],
            &[0xe0],
            &[0xf8, 0x20],
            // Text that is not UTF-8.
            &[0x61, 0xff],
            &[0x62, 0xc3, 0x28],
            // Cut short: a head, a string and an array.
            &[],
            &[0x18],
            &[0x19, 0x01],
            &[0x42, 0x00],
            &[0x82, 0x01],
            &[0xa1, 0x01],
            // Something after the one item.
            &[0x00, 0x00],
        ] {
            assert_eq!(whole(bytes), Err(Malformed), "{bytes:02x?}");
        }
    }

    #[test]
    fn oa_64_a_maps_keys_are_integers_or_text_and_none_is_there_twice() {
        let Ok(Item::Map(entries)) = whole(&[0xa2, 0x01, 0x02, 0x61, b'a', 0xf5]) else { panic!("a map") };
        assert_eq!(entries.len(), 2);
        assert_eq!(value_of(&entries, Key::Int(1)), Some(&Item::Int(2)));
        assert_eq!(value_of(&entries, Key::Text("a")), Some(&Item::Bool(true)));
        assert_eq!(value_of(&entries, Key::Int(2)), None);
        assert_eq!(entries.first().map(|entry| entry.encoded_key), Some(&[0x01][..]));
        assert_eq!(entries.get(1).map(|entry| entry.encoded_key), Some(&[0x61, b'a'][..]));

        // A byte string, an array, a map and a boolean as a key.
        for bytes in [&[0xa1, 0x41, 0x00, 0x00][..], &[0xa1, 0x80, 0x00], &[0xa1, 0xa0, 0x00], &[0xa1, 0xf5, 0x00]] {
            assert_eq!(whole(bytes), Err(Malformed), "{bytes:02x?}");
        }
        // One key twice: an integer, and text.
        assert_eq!(whole(&[0xa2, 0x01, 0x00, 0x01, 0x00]), Err(Malformed));
        assert_eq!(whole(&[0xa2, 0x61, b'a', 0x00, 0x61, b'a', 0x01]), Err(Malformed));
    }

    #[test]
    fn oa_64_four_levels_are_read_and_a_fifth_is_refused_even_empty() {
        // [[[[]]]] and {1: {1: {1: {}}}} are four levels.
        assert!(whole(&[0x81, 0x81, 0x81, 0x80]).is_ok());
        assert!(whole(&[0xa1, 0x01, 0xa1, 0x01, 0xa1, 0x01, 0xa0]).is_ok());
        // A fifth, empty: an array and a map.
        assert_eq!(whole(&[0x81, 0x81, 0x81, 0x81, 0x80]), Err(Malformed));
        assert_eq!(whole(&[0xa1, 0x01, 0xa1, 0x01, 0xa1, 0x01, 0xa1, 0x01, 0xa0]), Err(Malformed));
        assert_eq!(whole(&[0x81, 0x81, 0x81, 0x81, 0xa0]), Err(Malformed));
        // Strings and integers at the fourth level are not a level.
        assert!(whole(&[0x81, 0x81, 0x81, 0x81, 0x00]).is_ok());
    }

    #[test]
    fn oa_64_a_count_the_input_cannot_hold_is_refused_before_it_is_read() {
        // An array and a map that claim four thousand million entries, in five bytes.
        assert_eq!(whole(&[0x9a, 0xff, 0xff, 0xff, 0xff]), Err(Malformed));
        assert_eq!(whole(&[0xba, 0xff, 0xff, 0xff, 0xff]), Err(Malformed));
        assert_eq!(whole(&[0x5a, 0xff, 0xff, 0xff, 0xff]), Err(Malformed));
    }

    #[test]
    fn oa_64_the_canonical_order_is_major_type_then_length_then_bytes() {
        let ordered = |bytes: &[u8]| match whole(bytes) {
            Ok(Item::Map(entries)) => in_canonical_order(&entries),
            other => panic!("not a map: {other:?}"),
        };
        // 1, 3, -1, -2, -3: the order of an ES256 key's labels.
        assert!(ordered(&[0xa5, 0x01, 0x00, 0x03, 0x00, 0x20, 0x00, 0x21, 0x00, 0x22, 0x00]));
        // A negative integer before a positive one, and a higher integer before a lower one.
        assert!(!ordered(&[0xa2, 0x20, 0x00, 0x01, 0x00]));
        assert!(!ordered(&[0xa2, 0x03, 0x00, 0x01, 0x00]));
        // The shorter key first: 23 before 24, and "b" before "aa".
        assert!(ordered(&[0xa2, 0x17, 0x00, 0x18, 0x18, 0x00]));
        assert!(ordered(&[0xa2, 0x61, b'b', 0x00, 0x62, b'a', b'a', 0x00]));
        assert!(!ordered(&[0xa2, 0x62, b'a', b'a', 0x00, 0x61, b'b', 0x00]));
        // Integers before text.
        assert!(ordered(&[0xa2, 0x20, 0x00, 0x61, b'a', 0x00]));
        assert!(!ordered(&[0xa2, 0x61, b'a', 0x00, 0x20, 0x00]));
        assert!(ordered(&[0xa0]));
    }

    #[test]
    fn read_one_returns_what_follows_the_item() {
        assert_eq!(read_one(&[0x01, 0xaa, 0xbb]), Ok((Item::Int(1), &[0xaa, 0xbb][..])));
        assert_eq!(read_one(&[]), Err(Malformed));
    }
}
