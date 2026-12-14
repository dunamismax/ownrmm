//! Who a request came from: the reverse proxy's mark, and the client address as a salted hash.
//!
//! The server never sees a client's connection: the reverse proxy does, and writes the peer address into one
//! header (PR-114). The server believes that header only on a request that carries the proxy's mark, a secret
//! the proxy and the server share, because on a host that other sites share any local account can connect to
//! a loopback port (TM-48). The address is used for one thing, a rate limit's key, and only as a salted hash:
//! it is never stored, logged or passed on.

use std::fmt;
use std::net::IpAddr;

use ownrmm_proto::encoding::{hex_encode, sha256};

/// The header in which the proxy puts its mark. The proxy sets it, replacing anything a client sent.
pub const PROXY_MARK_HEADER: &str = "x-ownrmm-proxy";
/// The header in which the proxy puts the address of the peer it accepted. The proxy sets it, replacing
/// anything a client sent (PR-114).
pub const CLIENT_ADDRESS_HEADER: &str = "x-ownrmm-client-address";

/// Thirty-two random bytes, made when the server starts and never stored. A client's key is therefore
/// different after every restart, and a key in a log line cannot be turned back into an address by anyone who
/// does not hold the running server's memory.
#[derive(Clone)]
pub struct Salt([u8; 32]);

impl Salt {
    /// A salt from random bytes.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for Salt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Salt(..)")
    }
}

/// What a [`ClientKey`] made by [`ClientKey::of_name`] is the key of. The numbers differ from the `4` and `6`
/// that begin an address's hash input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameKind {
    /// An e-mail address a sign-in attempt named, whether or not an operator has it.
    Account = 0xa1,
    /// An operator's identifier.
    Operator = 0xa2,
    /// A passkey assertion's user handle bytes when nothing names an operator (OA-74). Kept apart from
    /// [`Self::Account`] so raw handle bytes cannot collide with an operator's e-mail address.
    UserHandle = 0xa3,
}

/// A client address as a rate limit knows it: the first 16 bytes of SHA-256 over the salt and the address.
///
/// An IPv4 address is hashed whole, and an IPv6 address by its `/64` (AGENTS.md section 11), since one
/// machine is given a whole `/64` to choose addresses from. An IPv4 address written as IPv6
/// (`::ffff:203.0.113.7`) is the IPv4 address.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientKey([u8; 16]);

impl ClientKey {
    /// The key for an address.
    #[must_use]
    pub fn of(salt: &Salt, address: IpAddr) -> Self {
        let mut input = Vec::with_capacity(32 + 1 + 8);
        input.extend_from_slice(&salt.0);
        let v4 = match address {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped(),
        };
        match (v4, address) {
            (Some(v4), _) => {
                input.push(4);
                input.extend_from_slice(&v4.octets());
            }
            (None, IpAddr::V6(v6)) => {
                input.push(6);
                input.extend(v6.octets().into_iter().take(8));
            }
            // An IPv4 address always has `v4` set.
            (None, IpAddr::V4(_)) => {}
        }
        let digest = sha256(&input);
        let mut key = [0_u8; 16];
        key.copy_from_slice(digest.get(..16).unwrap_or(&[0; 16]));
        Self(key)
    }

    /// The key of something that is not an address but is limited the same way: an account that a sign-in
    /// names, or an operator who is proving a second factor. `kind` keeps the two apart, and apart from every
    /// address, whose hash input never starts with it.
    #[must_use]
    pub fn of_name(salt: &Salt, kind: NameKind, name: &[u8]) -> Self {
        let mut input = Vec::with_capacity(32 + 1 + name.len());
        input.extend_from_slice(&salt.0);
        input.push(kind as u8);
        input.extend_from_slice(name);
        let digest = sha256(&input);
        let mut key = [0_u8; 16];
        key.copy_from_slice(digest.get(..16).unwrap_or(&[0; 16]));
        Self(key)
    }

    /// The key for a test, from bytes the test chose.
    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Eight hex characters of the key, for a log line: enough to see that two requests came from one
    /// address, and nothing that says which.
    #[must_use]
    pub fn short(&self) -> String {
        hex_encode(self.0.get(..4).unwrap_or_default())
    }
}

impl fmt::Debug for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientKey({})", self.short())
    }
}

/// Reads the address the proxy wrote: one IPv4 or IPv6 address, with no port, brackets or zone.
#[must_use]
pub fn parse_client_address(value: &[u8]) -> Option<IpAddr> {
    // The longest IPv6 text is 45 bytes; nothing longer is parsed.
    if value.len() > 45 {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// One listener's proxy mark, kept as a hash so that the comparison's timing says nothing about the secret.
#[derive(Clone)]
pub struct ProxyMark([u8; 32]);

impl ProxyMark {
    /// The mark for a secret. `salt` is this process's.
    #[must_use]
    pub fn new(salt: &Salt, secret: &str) -> Self {
        Self(Self::digest(salt, secret.as_bytes()))
    }

    fn digest(salt: &Salt, presented: &[u8]) -> [u8; 32] {
        let mut input = Vec::with_capacity(32 + presented.len());
        input.extend_from_slice(&salt.0);
        input.extend_from_slice(presented);
        sha256(&input)
    }

    /// Whether `presented` is the secret. Both sides are hashed with the process's salt first, so how long
    /// the comparison of the two hashes takes depends on bytes an attacker can neither choose nor predict.
    #[must_use]
    pub fn matches(&self, salt: &Salt, presented: &[u8]) -> bool {
        // A mark is at most 128 bytes (`config::PROXY_SECRET_BYTES`); nothing longer is hashed.
        presented.len() <= 128 && Self::digest(salt, presented) == self.0
    }
}

impl fmt::Debug for ProxyMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyMark(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(salt: &Salt, address: &str) -> ClientKey {
        ClientKey::of(salt, address.parse().expect("an address"))
    }

    #[test]
    fn pr_114_an_ipv6_address_is_keyed_by_its_64_and_an_ipv4_address_whole() {
        let salt = Salt::new([7; 32]);
        assert_eq!(key(&salt, "2001:db8:1:2::1"), key(&salt, "2001:db8:1:2:ffff:ffff:ffff:ffff"));
        assert_ne!(key(&salt, "2001:db8:1:2::1"), key(&salt, "2001:db8:1:3::1"));
        assert_ne!(key(&salt, "203.0.113.7"), key(&salt, "203.0.113.8"));
        // An IPv4 address written as IPv6 is the same client.
        assert_eq!(key(&salt, "::ffff:203.0.113.7"), key(&salt, "203.0.113.7"));
        // An IPv4 address and the IPv6 /64 whose first bytes are the same numbers are different clients.
        assert_ne!(key(&salt, "1.2.3.4"), key(&salt, "102:304::"));
    }

    #[test]
    fn pr_114_the_key_depends_on_the_salt_and_shows_nothing_of_the_address() {
        let first = key(&Salt::new([1; 32]), "203.0.113.7");
        let second = key(&Salt::new([2; 32]), "203.0.113.7");
        assert_ne!(first, second);
        let shown = format!("{first:?} {}", first.short());
        assert!(!shown.contains("203") && !shown.contains("113"), "{shown}");
        assert_eq!(first.short().len(), 8);
        assert!(!format!("{:?}", Salt::new([9; 32])).contains('9'));
    }

    #[test]
    fn the_client_address_is_one_plain_address_or_nothing() {
        assert_eq!(parse_client_address(b"203.0.113.7"), Some("203.0.113.7".parse().expect("v4")));
        assert_eq!(parse_client_address(b"2001:db8::1"), Some("2001:db8::1".parse().expect("v6")));
        for bad in [
            &b""[..],
            b"203.0.113.7:4431",
            b"[2001:db8::1]",
            b"fe80::1%eth0",
            b"203.0.113.7, 10.0.0.1",
            b" 203.0.113.7",
            b"example.com",
            b"203.0.113.256",
            b"\xff\xfe",
            &[b'1'; 46],
        ] {
            assert_eq!(parse_client_address(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn tm_48_a_mark_matches_its_secret_and_nothing_else() {
        let salt = Salt::new([3; 32]);
        let secret = "a-proxy-mark-0123456789abcdef0123456789";
        let mark = ProxyMark::new(&salt, secret);
        assert!(mark.matches(&salt, secret.as_bytes()));
        assert!(!mark.matches(&salt, b""));
        assert!(!mark.matches(&salt, &secret.as_bytes()[..secret.len() - 1]));
        assert!(!mark.matches(&salt, format!("{secret}x").as_bytes()));
        assert!(!mark.matches(&salt, secret.to_uppercase().as_bytes()));
        assert!(!mark.matches(&salt, &[b'a'; 4096]));
        assert!(!format!("{mark:?}").contains("proxy-mark"));
    }

    #[test]
    fn oa_74_name_kinds_keep_accounts_operators_and_user_handles_apart() {
        let salt = Salt::new([5; 32]);
        let bytes = b"ada@example.test";
        let account = ClientKey::of_name(&salt, NameKind::Account, bytes);
        let operator = ClientKey::of_name(&salt, NameKind::Operator, bytes);
        let handle = ClientKey::of_name(&salt, NameKind::UserHandle, bytes);
        assert_ne!(account, operator);
        assert_ne!(account, handle);
        assert_ne!(operator, handle);
    }
}
