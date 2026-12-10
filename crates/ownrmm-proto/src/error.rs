//! The errors a decoder returns.

use std::fmt;

/// Why a decoder refused its input.
///
/// No variant carries any of the input: a refused message can hold a token or a script parameter, and an
/// error is the kind of value that ends up in a log (AGENTS.md section 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The message is larger than the limit for its kind (PR-18). Checked before anything is parsed.
    TooLarge,
    /// The bytes are not UTF-8 (PR-9).
    NotUtf8,
    /// The text is not JSON, or has something after its one value.
    Syntax,
    /// The top-level value is not an object (PR-9).
    NotAnObject,
    /// Nesting is deeper than 16 levels (PR-18).
    TooDeep,
    /// An object names a member twice (PR-10).
    DuplicateMember,
    /// A number has a fraction or an exponent, or is outside ±(2^53 − 1) (PR-11).
    NotAnInteger,
    /// A string escape names half of a surrogate pair (PR-10).
    UnpairedSurrogate,
    /// Bytes that should be base64url without padding are not, or have more than one encoding (PR-13).
    BadBase64,
    /// The JSON is well formed, but a member is missing, has the wrong type, is out of range, is over its
    /// limit or is an enumeration value this version does not know (PR-12).
    Invalid,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "the message is over its size limit",
            Self::NotUtf8 => "the message is not UTF-8",
            Self::Syntax => "the message is not one JSON value",
            Self::NotAnObject => "the message is not a JSON object",
            Self::TooDeep => "the message nests deeper than 16 levels",
            Self::DuplicateMember => "an object names a member twice",
            Self::NotAnInteger => "a number is not an integer within ±(2^53 − 1)",
            Self::UnpairedSurrogate => "a string holds half of a surrogate pair",
            Self::BadBase64 => "a value is not base64url without padding",
            Self::Invalid => "a member is missing, malformed, out of range or over its limit",
        })
    }
}

impl std::error::Error for DecodeError {}

/// Why a message could not be encoded: the value breaks a rule its own decoder would refuse.
///
/// Encoding checks what decoding checks, so nothing this crate writes is refused by a peer that follows the
/// spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeError(pub DecodeError);

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the message would be refused by its own decoder: {}", self.0)
    }
}

impl std::error::Error for EncodeError {}

impl From<DecodeError> for EncodeError {
    fn from(error: DecodeError) -> Self {
        Self(error)
    }
}
