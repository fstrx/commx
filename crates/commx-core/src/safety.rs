//! Safety numbers: what two people read to each other, over a call or in
//! person, to know nobody sits between them.

use crate::identity::PublicIdentity;

/// Six groups of five digits (about 100 bits), the same for both people.
pub fn safety_number(a: &PublicIdentity, b: &PublicIdentity) -> String {
    let (lo, hi) = if (a.sign_pk, a.dh_pk) <= (b.sign_pk, b.dh_pk) { (a, b) } else { (b, a) };
    let mut material = Vec::with_capacity(128);
    for id in [lo, hi] {
        material.extend_from_slice(&id.sign_pk);
        material.extend_from_slice(&id.dh_pk);
    }
    let h = blake3::derive_key("commx safety number v1", &material);
    h.as_chunks::<5>()
        .0
        .iter()
        .take(6)
        .map(|c| {
            let n = c.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
            format!("{:05}", n % 100_000)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    #[test]
    fn both_sides_see_the_same_number_and_nobody_else_does() {
        let [a, b, m] = ["a", "b", "m"].map(|n| Identity::generate(n).public());
        let n = safety_number(&a, &b);
        assert_eq!(n, safety_number(&b, &a));
        assert_ne!(n, safety_number(&a, &m));
        assert_eq!(n.len(), 6 * 5 + 5);
        assert!(n.chars().all(|c| c.is_ascii_digit() || c == ' '));
    }
}
