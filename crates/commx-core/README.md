# commx-core

What [commx](https://github.com/fstrx/commx), an encrypted chat that forgets,
and [cxn](https://crates.io/crates/cxn), small private networks, have in common:

- identities, and the numbers people compare to be sure who's who
- invites
- the signed chain that puts everything in one order
- the message formats, padding and key derivation (X25519 with ML-KEM-768)
- memory for keys that's locked and wiped

**You probably want [`cxn`](https://crates.io/crates/cxn) instead.** This is a
crate of its own so that both can use it. Its API changes whenever they need it
to, and it never touches the network.

The protocol is in
[SPEC.md](https://github.com/fstrx/commx/blob/main/SPEC.md). Nobody outside the
project has reviewed it.

License: AGPL-3.0-or-later.
