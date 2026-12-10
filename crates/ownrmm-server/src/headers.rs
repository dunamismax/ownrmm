//! The response headers every response carries (AGENTS.md section 11).
//!
//! The list is kept once, in `web/scripts/lib/security-headers.js`, which the console's own tests serve
//! their pages with. This is the server's copy, and a test below fails when the two differ, in either
//! direction. Caddy's copy is checked against the same file when `P1.9` writes it.

use axum::http::header::{CACHE_CONTROL, HeaderName, HeaderValue};
use axum::response::Response;

/// The Content-Security-Policy: everything from the console's own origin and nothing from anywhere else, no
/// inline script or style, no plugin, and no page that frames it.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; \
     font-src 'self'; connect-src 'self'; worker-src 'self'; form-action 'self'; base-uri 'self'; \
     object-src 'none'; frame-ancestors 'none'";

/// Every security header, by name.
pub const SECURITY_HEADERS: [(&str, &str); 7] = [
    ("content-security-policy", CONTENT_SECURITY_POLICY),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    (
        "permissions-policy",
        "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
    ),
    ("strict-transport-security", "max-age=63072000; includeSubDomains"),
];

/// Puts the security headers on a response, replacing any it already had under those names, and marks it as
/// never to be stored: every response this server makes is an API answer about the present moment.
pub fn apply(response: &mut Response) {
    let headers = response.headers_mut();
    for (name, value) in SECURITY_HEADERS {
        headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
    }
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The console's list. Read when this test is compiled, so the test needs no file access when it runs.
    const CONSOLE_LIST: &str = include_str!("../../../web/scripts/lib/security-headers.js");

    #[test]
    fn the_servers_headers_are_the_consoles_list_exactly() {
        // Every header of the server's is in the console's file with the same value. The policy is written
        // there as a list of directives; every other value is one quoted string.
        for (name, value) in SECURITY_HEADERS {
            assert!(CONSOLE_LIST.contains(&format!("'{name}':")), "{name} is not in the console's list");
            if name == "content-security-policy" {
                for directive in value.split("; ") {
                    assert!(CONSOLE_LIST.contains(&format!("\"{directive}\"")), "{directive} is not in the console's");
                }
            } else {
                assert!(CONSOLE_LIST.contains(&format!("'{value}'")), "{name}: the console's value differs");
            }
        }
        // And the console's file has nothing the server lacks: the same number of headers and of directives.
        // In that file a header's line starts with a tab and a single quote, and a directive's with a tab and
        // a double quote.
        let console_headers =
            CONSOLE_LIST.lines().filter(|line| line.starts_with("\t'") && line.contains("':")).count();
        assert_eq!(console_headers, SECURITY_HEADERS.len(), "the console's list has a different number of headers");
        let console_directives = CONSOLE_LIST.lines().filter(|line| line.starts_with("\t\"")).count();
        assert_eq!(console_directives, CONTENT_SECURITY_POLICY.split("; ").count());
    }

    #[test]
    fn every_header_is_set_and_an_earlier_value_is_replaced() {
        let mut response = Response::new(axum::body::Body::empty());
        response.headers_mut().insert("x-content-type-options", HeaderValue::from_static("sniff"));
        response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("public, max-age=60"));
        apply(&mut response);
        for (name, value) in SECURITY_HEADERS {
            let values: Vec<_> = response.headers().get_all(name).iter().collect();
            assert_eq!(values, [value], "{name}");
        }
        assert_eq!(response.headers().get(CACHE_CONTROL).map(HeaderValue::as_bytes), Some(&b"no-store"[..]));
    }
}
