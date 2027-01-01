# cxn

Share what runs on your machine with people you trust, without putting it on the
internet. Someone hosts a small private network and hands out invites. What
members send each other is encrypted from one to the other, so the host carries
it but can't read it. When the network ends, it's gone.

```
cargo install cxn-cli
```

Bob shows Alice the website he's working on:

```
bob$   cxn new lounge --as bob          # prints an invite for one person
bob$   cxn expose 8080 --as web

alice$ cxn join --as alice              # asks for the invite
alice$ cxn ls bob.lounge
alice$ cxn open bob.lounge:8080
```

`cxn open` needs Chrome (or a browser built on it) or Firefox. It uses a window
of its own that reaches nothing but cxn and forgets everything when it's closed.

It isn't only for websites:

| | |
|---|---|
| `cxn map bob.lounge:5432` | makes it a port of your own machine, for any program that speaks TCP |
| `cxn map bob.lounge:27015 --udp` | the same for UDP, so for most games. Bob shares his server with `cxn expose 27015 --udp` |
| `eval "$(cxn env)"` | lets programs that use a SOCKS5 proxy reach names like `bob.lounge.cxn` |
| `cxn expose 8080 --to alice` | shares something with one member only |
| `cxn verify alice.lounge` | shows a number to compare, to be sure it's Alice and nobody in between |
| `cxn direct` | connects to members without the host, if they allow it too |

`cxn help` lists the rest.

## Who can reach you

- The host has to be reachable: on the same network, through an open port, or
  over Tor. `cxn new lounge --open-port` asks your router to open one, and says
  whether it did. Whoever sees an invite then learns your IP address.
- If your router doesn't do that, forward port 4790 in its settings, for TCP and
  for UDP, and use `cxn start --advertise your.address:4790`. If your provider
  shares one address among many customers, neither works; Tor does.
- `cxn start --tor` does everything over Tor, if you have the `tor` program.
  Nobody needs a forwarded port then, and nobody learns anybody's IP address.
  Without it, the host sees the members' addresses and they see the host's.
- Tor is slow. `--show-ip` with `cxn new` and `cxn join` uses it only to meet:
  what you and the host send each other then goes straight there, through both
  routers. You learn each other's IP address, so both have to ask for it, and
  both need IPv6. If it doesn't work out, everything stays on Tor.
- Without IPv6, both can start with `cxn start --tor --stun SERVER`. That asks a
  STUN server you pick where you're seen on the internet, and whoever runs it
  learns your IP address and when you try.
- Exposing a program means trusting everyone it's exposed to with that
  program's bugs.

**Early, and not stable.** The protocol and the commands will change, and
everyone in a network should run the same version. Nobody outside the project
has reviewed the security. The design, and what it doesn't protect against, is
in [CXN.md](https://github.com/fstrx/commx/blob/main/CXN.md).

To do the same from a Rust program, use the crate
[`cxn`](https://crates.io/crates/cxn).

License: AGPL-3.0-or-later.
