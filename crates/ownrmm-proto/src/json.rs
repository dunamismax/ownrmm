//! Strict JSON: the encoding rules of `docs/spec/protocol.md`, section 3.
//!
//! One parser reads every message. It checks the size before it reads a byte (PR-18), refuses a duplicate
//! member name and half a surrogate pair (PR-10), accepts only integers within ±(2^53 − 1) (PR-11) and stops
//! at 16 levels of nesting (PR-18). Typed messages are then built from the [`Value`] this parser produced,
//! never from a second reading of the bytes, so no two parsers can disagree about what a message says.

use std::collections::BTreeMap;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::{DecodeError, EncodeError};

/// The deepest nesting a message may have (PR-18). The top-level object is level 1.
pub const MAX_DEPTH: usize = 16;

/// The largest integer a message may carry: 2^53 − 1 (PR-11).
pub const MAX_INT: i64 = (1 << 53) - 1;

/// A JSON value under the rules of section 3. Objects keep their members in ascending order of their names'
/// UTF-8 bytes, which is the order the canonical form writes them in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// An integer within ±(2^53 − 1).
    Int(i64),
    /// A string of valid Unicode.
    Str(String),
    /// An array.
    Array(Vec<Value>),
    /// An object with no member named twice.
    Object(BTreeMap<String, Value>),
}

/// Parses one message: a JSON object of at most `max_len` bytes.
///
/// # Errors
///
/// A [`DecodeError`] that says which rule of section 3 the bytes broke. It never panics, and it allocates no
/// more than a small multiple of the input's size.
pub fn parse(bytes: &[u8], max_len: usize) -> Result<Value, DecodeError> {
    if bytes.len() > max_len {
        return Err(DecodeError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| DecodeError::NotUtf8)?;
    let mut parser = Parser { src: text.as_bytes(), pos: 0 };
    parser.skip_whitespace();
    if parser.peek() != Some(b'{') {
        // A byte-order mark is not whitespace, so a message that starts with one ends here (PR-9).
        return Err(if parser.looks_like_a_value() { DecodeError::NotAnObject } else { DecodeError::Syntax });
    }
    let value = parser.value(1)?;
    parser.skip_whitespace();
    if parser.pos != parser.src.len() {
        return Err(DecodeError::Syntax);
    }
    Ok(value)
}

/// Parses one message and builds a typed value from it.
///
/// # Errors
///
/// What [`parse`] returns, or [`DecodeError::Invalid`] when the JSON is well formed and the type refuses it.
pub fn decode<T: DeserializeOwned>(bytes: &[u8], max_len: usize) -> Result<T, DecodeError> {
    from_value(parse(bytes, max_len)?)
}

/// Builds a typed value from a parsed one.
///
/// # Errors
///
/// [`DecodeError::Invalid`]. The serde error is dropped on purpose: its text quotes the offending value.
pub fn from_value<T: DeserializeOwned>(value: Value) -> Result<T, DecodeError> {
    serde_json::from_value(value.into()).map_err(|_| DecodeError::Invalid)
}

/// Writes a typed value as JSON and proves the result is a message this module's own parser accepts within
/// `max_len` bytes.
///
/// # Errors
///
/// [`EncodeError`] when the value holds something section 3 refuses: an integer out of range, a message over
/// its limit, nesting that is too deep.
pub fn encode<T: Serialize>(value: &T, max_len: usize) -> Result<Vec<u8>, EncodeError> {
    let bytes = serde_json::to_vec(value).map_err(|_| EncodeError(DecodeError::Invalid))?;
    parse(&bytes, max_len)?;
    Ok(bytes)
}

/// Writes a value in its canonical form (MT-60): members in ascending order of their names' UTF-8 bytes, no
/// whitespace, and each string written one way. Two equal values always give the same bytes.
#[must_use]
pub fn to_canonical(value: &Value) -> Vec<u8> {
    to_canonical_with_capacity(value, 0)
}

/// Writes a value in its canonical form (MT-60) into a buffer pre-allocated with `capacity` bytes.
///
/// Pre-allocating avoids intermediate heap reallocations when the encoded JSON carries secret credentials
/// (such as Pushover `token`/`user` fields that sort last in canonical key order, `AL-40.2`, `TM-34`).
#[must_use]
pub fn to_canonical_with_capacity(value: &Value, capacity: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(capacity);
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Int(number) => out.extend_from_slice(number.to_string().as_bytes()),
        Value::Str(text) => write_canonical_string(text, out),
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_canonical(item, out);
            }
            out.push(b']');
        }
        Value::Object(members) => {
            out.push(b'{');
            for (index, (name, member)) in members.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_canonical_string(name, out);
                out.push(b':');
                write_canonical(member, out);
            }
            out.push(b'}');
        }
    }
}

fn write_canonical_string(text: &str, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for &byte in text.as_bytes() {
        match byte {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x00..=0x1f => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(byte >> 4)]);
                out.push(HEX[usize::from(byte & 0x0f)]);
            }
            _ => out.push(byte),
        }
    }
    out.push(b'"');
}

impl From<Value> for serde_json::Value {
    fn from(value: Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(flag) => Self::Bool(flag),
            Value::Int(number) => Self::Number(number.into()),
            Value::Str(text) => Self::String(text),
            Value::Array(items) => Self::Array(items.into_iter().map(Into::into).collect()),
            Value::Object(members) => {
                Self::Object(members.into_iter().map(|(name, member)| (name, member.into())).collect())
            }
        }
    }
}

/// Converts a `serde_json::Value` into [`Value`], enforcing [`MAX_DEPTH`] and [`MAX_INT`] (`PR-11`, `PR-18`).
///
/// # Errors
///
/// [`DecodeError::TooDeep`] when nesting exceeds [`MAX_DEPTH`], or [`DecodeError::NotAnInteger`] when a
/// number is non-integral or outside `[-MAX_INT, MAX_INT]`.
pub fn from_serde(value: &serde_json::Value) -> Result<Value, DecodeError> {
    from_serde_depth(value, 1)
}

fn from_serde_depth(value: &serde_json::Value, depth: usize) -> Result<Value, DecodeError> {
    match value {
        serde_json::Value::Null => Ok(Value::Null),
        serde_json::Value::Bool(flag) => Ok(Value::Bool(*flag)),
        serde_json::Value::Number(num) => {
            let integer = num.as_i64().ok_or(DecodeError::NotAnInteger)?;
            if !(-MAX_INT..=MAX_INT).contains(&integer) {
                return Err(DecodeError::NotAnInteger);
            }
            Ok(Value::Int(integer))
        }
        serde_json::Value::String(text) => Ok(Value::Str(text.clone())),
        serde_json::Value::Array(items) => {
            if depth > MAX_DEPTH {
                return Err(DecodeError::TooDeep);
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(from_serde_depth(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        serde_json::Value::Object(map) => {
            if depth > MAX_DEPTH {
                return Err(DecodeError::TooDeep);
            }
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), from_serde_depth(v, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
    }
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn looks_like_a_value(&self) -> bool {
        matches!(self.peek(), Some(b'[' | b'"' | b'-' | b'0'..=b'9' | b't' | b'f' | b'n'))
    }

    fn expect(&mut self, literal: &[u8]) -> Result<(), DecodeError> {
        let end = self.pos.checked_add(literal.len()).ok_or(DecodeError::Syntax)?;
        if self.src.get(self.pos..end) == Some(literal) {
            self.pos = end;
            Ok(())
        } else {
            Err(DecodeError::Syntax)
        }
    }

    /// Parses one value. `depth` is the level an array or object found here would be at.
    fn value(&mut self, depth: usize) -> Result<Value, DecodeError> {
        match self.peek() {
            Some(b'{') => {
                if depth > MAX_DEPTH {
                    return Err(DecodeError::TooDeep);
                }
                self.object(depth)
            }
            Some(b'[') => {
                if depth > MAX_DEPTH {
                    return Err(DecodeError::TooDeep);
                }
                self.array(depth)
            }
            Some(b'"') => self.string().map(Value::Str),
            Some(b't') => self.expect(b"true").map(|()| Value::Bool(true)),
            Some(b'f') => self.expect(b"false").map(|()| Value::Bool(false)),
            Some(b'n') => self.expect(b"null").map(|()| Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(DecodeError::Syntax),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, DecodeError> {
        self.pos += 1;
        let mut members = BTreeMap::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(DecodeError::Syntax);
            }
            let name = self.string()?;
            self.skip_whitespace();
            if self.bump() != Some(b':') {
                return Err(DecodeError::Syntax);
            }
            self.skip_whitespace();
            let member = self.value(depth + 1)?;
            if members.insert(name, member).is_some() {
                return Err(DecodeError::DuplicateMember);
            }
            self.skip_whitespace();
            match self.bump() {
                Some(b',') => {}
                Some(b'}') => return Ok(Value::Object(members)),
                _ => return Err(DecodeError::Syntax),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, DecodeError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_whitespace();
            items.push(self.value(depth + 1)?);
            self.skip_whitespace();
            match self.bump() {
                Some(b',') => {}
                Some(b']') => return Ok(Value::Array(items)),
                _ => return Err(DecodeError::Syntax),
            }
        }
    }

    fn number(&mut self) -> Result<Value, DecodeError> {
        let negative = self.peek() == Some(b'-');
        if negative {
            self.pos += 1;
        }
        let first = self.bump().ok_or(DecodeError::Syntax)?;
        if !first.is_ascii_digit() {
            return Err(DecodeError::Syntax);
        }
        let mut magnitude = i64::from(first - b'0');
        let mut in_range = true;
        while let Some(digit) = self.peek().filter(u8::is_ascii_digit) {
            if first == b'0' {
                // JSON has no leading zero.
                return Err(DecodeError::Syntax);
            }
            self.pos += 1;
            match magnitude.checked_mul(10).and_then(|scaled| scaled.checked_add(i64::from(digit - b'0'))) {
                Some(next) if next <= MAX_INT => magnitude = next,
                _ => in_range = false,
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) || !in_range {
            return Err(DecodeError::NotAnInteger);
        }
        Ok(Value::Int(if negative { -magnitude } else { magnitude }))
    }

    fn string(&mut self) -> Result<String, DecodeError> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            let start = self.pos;
            while let Some(byte) = self.peek() {
                if byte == b'"' || byte == b'\\' || byte < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            // The source is valid UTF-8 and a run ends only at an ASCII byte, so each run is valid too.
            let run = self.src.get(start..self.pos).ok_or(DecodeError::Syntax)?;
            out.push_str(std::str::from_utf8(run).map_err(|_| DecodeError::NotUtf8)?);
            match self.bump() {
                Some(b'"') => return Ok(out),
                Some(b'\\') => out.push(self.escape()?),
                // A raw control character, or the end of the input inside a string.
                _ => return Err(DecodeError::Syntax),
            }
        }
    }

    fn escape(&mut self) -> Result<char, DecodeError> {
        Ok(match self.bump().ok_or(DecodeError::Syntax)? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.hex4()?;
                let code = match first {
                    0xd800..=0xdbff => {
                        if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                            return Err(DecodeError::UnpairedSurrogate);
                        }
                        let second = self.hex4()?;
                        if !(0xdc00..=0xdfff).contains(&second) {
                            return Err(DecodeError::UnpairedSurrogate);
                        }
                        0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
                    }
                    0xdc00..=0xdfff => return Err(DecodeError::UnpairedSurrogate),
                    other => other,
                };
                char::from_u32(code).ok_or(DecodeError::UnpairedSurrogate)?
            }
            _ => return Err(DecodeError::Syntax),
        })
    }

    fn hex4(&mut self) -> Result<u32, DecodeError> {
        let mut code = 0;
        for _ in 0..4 {
            let digit = self.bump().and_then(|byte| char::from(byte).to_digit(16)).ok_or(DecodeError::Syntax)?;
            code = code * 16 + digit;
        }
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(text: &str) -> DecodeError {
        parse(text.as_bytes(), 1 << 20).expect_err(text)
    }

    #[test]
    fn pr_9_a_message_is_one_utf8_object_with_no_byte_order_mark() {
        assert!(parse(b"{}", 16).is_ok());
        assert!(parse(b" \n{\"a\":1}\r\n", 64).is_ok());
        assert_eq!(err("[1]"), DecodeError::NotAnObject);
        assert_eq!(err("\"text\""), DecodeError::NotAnObject);
        assert_eq!(err("7"), DecodeError::NotAnObject);
        assert_eq!(err("\u{feff}{}"), DecodeError::Syntax);
        assert_eq!(err("{} {}"), DecodeError::Syntax);
        assert_eq!(err(""), DecodeError::Syntax);
        assert_eq!(parse(&[b'{', 0xff, b'}'], 16), Err(DecodeError::NotUtf8));
    }

    #[test]
    fn pr_10_a_duplicate_member_is_refused_at_any_depth_and_however_it_is_spelled() {
        assert_eq!(err(r#"{"a":1,"a":2}"#), DecodeError::DuplicateMember);
        assert_eq!(err(r#"{"x":{"a":1,"a":2}}"#), DecodeError::DuplicateMember);
        // The same name written with an escape is still the same name.
        assert_eq!(err(r#"{"a":1,"\u0061":2}"#), DecodeError::DuplicateMember);
        assert!(parse(br#"{"a":1,"A":2}"#, 64).is_ok());
    }

    #[test]
    fn pr_10_half_a_surrogate_pair_is_refused() {
        assert_eq!(err(r#"{"a":"\ud800"}"#), DecodeError::UnpairedSurrogate);
        assert_eq!(err(r#"{"a":"\udc00"}"#), DecodeError::UnpairedSurrogate);
        assert_eq!(err(r#"{"a":"\ud800\u0041"}"#), DecodeError::UnpairedSurrogate);
        assert_eq!(err(r#"{"a":"\ud800x"}"#), DecodeError::UnpairedSurrogate);
        let value = parse(br#"{"a":"\ud83d\ude00"}"#, 64).expect("a whole pair is one character");
        assert_eq!(value, Value::Object(BTreeMap::from([("a".to_owned(), Value::Str("\u{1f600}".to_owned()))])));
    }

    #[test]
    fn pr_11_only_integers_within_two_to_the_53_are_numbers() {
        for text in [r#"{"a":1.0}"#, r#"{"a":1e3}"#, r#"{"a":1E3}"#, r#"{"a":0.5}"#] {
            assert_eq!(err(text), DecodeError::NotAnInteger, "{text}");
        }
        assert_eq!(err(r#"{"a":9007199254740992}"#), DecodeError::NotAnInteger);
        assert_eq!(err(r#"{"a":-9007199254740992}"#), DecodeError::NotAnInteger);
        assert_eq!(err(r#"{"a":99999999999999999999999999999999999999}"#), DecodeError::NotAnInteger);
        assert_eq!(err(r#"{"a":01}"#), DecodeError::Syntax);
        assert_eq!(err(r#"{"a":-}"#), DecodeError::Syntax);
        assert_eq!(err(r#"{"a":+1}"#), DecodeError::Syntax);
        let value = parse(br#"{"a":9007199254740991,"b":-9007199254740991,"c":0,"d":-0}"#, 128).expect("in range");
        assert_eq!(
            value,
            Value::Object(BTreeMap::from([
                ("a".to_owned(), Value::Int(MAX_INT)),
                ("b".to_owned(), Value::Int(-MAX_INT)),
                ("c".to_owned(), Value::Int(0)),
                ("d".to_owned(), Value::Int(0)),
            ]))
        );
    }

    #[test]
    fn pr_18_the_size_is_checked_before_anything_is_parsed() {
        // Over the limit and not even JSON: the answer is the size, so nothing was parsed.
        assert_eq!(parse(b"not json at all", 4), Err(DecodeError::TooLarge));
        assert_eq!(parse(b"{}", 2), Ok(Value::Object(BTreeMap::new())));
        assert_eq!(parse(b"{} ", 2), Err(DecodeError::TooLarge));
    }

    #[test]
    fn pr_18_nesting_stops_at_sixteen_levels() {
        let nested = |levels: usize| format!("{}{}", "{\"a\":".repeat(levels), "1".to_owned() + &"}".repeat(levels));
        assert!(parse(nested(16).as_bytes(), 1024).is_ok());
        assert_eq!(parse(nested(17).as_bytes(), 1024), Err(DecodeError::TooDeep));
        let arrays = |levels: usize| format!("{{\"a\":{}{}}}", "[".repeat(levels), "]".repeat(levels));
        assert!(parse(arrays(15).as_bytes(), 1024).is_ok());
        assert_eq!(parse(arrays(16).as_bytes(), 1024), Err(DecodeError::TooDeep));
        // A million open brackets must end in an error, not a stack overflow.
        assert_eq!(parse("{\"a\":".repeat(1_000_000).as_bytes(), usize::MAX), Err(DecodeError::TooDeep));
    }

    #[test]
    fn broken_json_is_a_syntax_error() {
        for text in [
            "{",
            "{\"a\"}",
            "{\"a\":}",
            "{\"a\":1,}",
            "{,}",
            "{\"a\":tru}",
            "{\"a\":\"\n\"}",
            "{\"a\":\"\\x\"}",
            "{\"a\":\"\\u12g4\"}",
            "{\"a\":\"unterminated",
            "{\"a\":[1,]}",
            "{a:1}",
            "{\"a\":1}x",
            "{\"a\":'b'}",
        ] {
            assert_eq!(err(text), DecodeError::Syntax, "{text:?}");
        }
    }

    #[test]
    fn mt_60_the_canonical_form_sorts_members_and_writes_each_string_one_way() {
        let value = parse(
            "{ \"b\" : [ true , null , -3 ] , \"a\" : \"q\\\"\\\\\\n\\u00e9\\/\" , \"\u{e9}\":{} }".as_bytes(),
            256,
        )
        .expect("valid");
        assert_eq!(
            String::from_utf8(to_canonical(&value)).expect("utf-8"),
            "{\"a\":\"q\\\"\\\\\\u000a\u{e9}/\",\"b\":[true,null,-3],\"\u{e9}\":{}}"
        );
        // The canonical form is itself a message, and parsing it gives the same value back.
        assert_eq!(parse(&to_canonical(&value), 256), Ok(value));
    }
}
