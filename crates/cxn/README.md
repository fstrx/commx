# cxn

Small private networks between people who trust each other. Someone hosts a
network and hands out invites. Its members open encrypted streams to each other,
which the host carries but can't read, or which go straight from one to the
other if both allow it. When the network ends, it's gone. With or without Tor.

```rust
use cxn::{Identity, Node, Options};

let node = Node::builder().start().await?;
let net = node.create(Identity::generate("bob"), Options::new("lounge")).await?;
println!("invite: {}", net.invite(None, None)?);

let mut port = net.listen(7000)?;
while let Some(stream) = port.accept().await {
    // AsyncRead + AsyncWrite. stream.peer() is a verified key.
}
```

And on the other side:

```rust
let net = node.join(Identity::generate("alice"), "cx1:...").await?;
let mut stream = net.connect("bob", 7000).await?;
```

For games and calls, where late is as bad as lost, there are datagrams:
`net.datagrams(27015, Life::Ms100)`. They go over UDP if it gets through, and
whoever holds one that has waited too long throws it out.

The program for everyone else is in `cxn-cli`:

```
bob$   cxn new lounge --as bob
bob$   cxn expose 8080 --as web
alice$ cxn join --as alice
alice$ cxn open bob.lounge:8080
```

Two members can skip the host with `cxn direct` (`Net::allow_direct`). Without
Tor they then learn each other's IP address, so both have to say yes.

**Early, and not stable.** The protocol and the API will change. Nobody outside
the project has reviewed the security. The design, and what it doesn't protect
against, is in
[CXN.md](https://github.com/fstrx/commx/blob/main/CXN.md).

License: AGPL-3.0-or-later. A program that links this crate has to be under a
compatible license.
