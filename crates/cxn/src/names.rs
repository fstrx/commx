//! Names and key addresses (CXN.md §4): `bob.lounge.cxn`, and the long one
//! that can't be faked.

use commx_core::identity::PublicIdentity;
use data_encoding::BASE32_NOPAD;

/// Longest name one label can hold, as in DNS.
const MAX_LABEL: usize = 63;
/// A key address: 32 bytes in base32.
const ADDR_LABEL: usize = 52;

/// `text` as a label, if it can be one: lowercase letters, digits, and `-`
/// inside.
pub fn label(text: &str) -> Option<String> {
    let l = text.to_ascii_lowercase();
    let ok = (1..=MAX_LABEL).contains(&l.len())
        && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !l.starts_with('-')
        && !l.ends_with('-');
    ok.then_some(l)
}

/// Not for a network: `bob.cxn` wouldn't say where the name ends.
pub(crate) fn reserved(network: &str) -> bool {
    network == "cxn"
}

/// The nearest label to a name that may not be one: "Bob's Lounge" gives
/// "bob-s-lounge".
pub fn nearest_label(text: &str) -> Option<String> {
    let mut l = String::new();
    for c in text.to_ascii_lowercase().chars() {
        match c {
            'a'..='z' | '0'..='9' => l.push(c),
            _ if !l.is_empty() && !l.ends_with('-') => l.push('-'),
            _ => {}
        }
    }
    l.truncate(MAX_LABEL - 4);
    label(l.trim_end_matches('-'))
}

/// A member's address, made from their keys: `….cxn`, 52 characters and the
/// ending.
pub fn key_address(id: &PublicIdentity) -> String {
    let both = [id.sign_pk, id.dh_pk].concat();
    let addr = blake3::derive_key("cxn address v0", &both);
    format!("{}.cxn", BASE32_NOPAD.encode(&addr).to_ascii_lowercase())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Host {
    /// `<alias>.<network>`
    Member { alias: String, network: String },
    /// The first label of a key address.
    Key(String),
}

/// `bob.lounge`, `bob.lounge.cxn`, `bob.lounge.cxn.alt` or a key address.
/// `strict`: only with the ending, where names of other kinds turn up too.
pub(crate) fn parse(host: &str, strict: bool) -> Option<Host> {
    let host = host.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    let host = host.strip_suffix(".alt").filter(|h| h.ends_with(".cxn")).unwrap_or(host);
    let host = match host.strip_suffix(".cxn") {
        Some(h) => h,
        None if strict => return None,
        None => host,
    };
    let mut parts = host.split('.');
    let (first, second) = (label(parts.next()?)?, parts.next());
    match (second, parts.next()) {
        (Some(network), None) => Some(Host::Member { alias: first, network: label(network)? }),
        (None, None) if first.len() == ADDR_LABEL => Some(Host::Key(first)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        assert_eq!(label("Bob-2").as_deref(), Some("bob-2"));
        for bad in ["", "-bob", "bob-", "b_b", "b.b", "bób", &"x".repeat(64)] {
            assert_eq!(label(bad), None, "{bad}");
        }
        assert_eq!(nearest_label("Bob's  Lounge!").as_deref(), Some("bob-s-lounge"));
        assert_eq!(nearest_label("мария"), None);
        assert!(nearest_label(&"ab ".repeat(90)).is_some());
    }

    #[test]
    fn hosts() {
        let bob = Some(Host::Member { alias: "bob".into(), network: "lounge".into() });
        for h in ["bob.lounge.cxn", "BOB.lounge.cxn.alt", "bob.lounge.cxn."] {
            assert_eq!(parse(h, true), bob, "{h}");
        }
        assert_eq!(parse("bob.lounge", false), bob);
        for h in ["bob.lounge", "bob.lounge.alt", "example.com", "127.0.0.1", "cxn", ".cxn"] {
            assert_eq!(parse(h, true), None, "{h}");
        }
        assert_eq!(parse("a.b.c.cxn", true), None);
        let key = commx_core::identity::Identity::generate("x").public();
        let addr = key_address(&key);
        assert_eq!(addr.len(), 56);
        assert_eq!(parse(&addr, true), Some(Host::Key(addr[..52].into())));
    }
}
