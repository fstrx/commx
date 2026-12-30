# cxn-ffi

The C library for cxn: small private networks between people who trust each
other. Any language that can call C can use it: C++, Python, Go, Swift, C#, and
most game engines.

Someone hosts a network and hands out invites. Its members open encrypted
streams to each other, which the host carries but can't read. When the network
ends, it's gone.

```c
cxn_node *node;
cxn_net *net;
cxn_start(NULL, &node);
cxn_join(node, "alice", "cx1:...", NULL, &net);

cxn_socket s = cxn_connect(net, "bob", 7000);
send(s, "hi", 2, 0);
```

A stream is an ordinary socket: `send`, `recv`, `poll`, `shutdown` and `close`
all work. There are no callbacks. If a stream is cut, `recv` fails with
`ECONNRESET`, so what ends without an error is complete.

## Building it

```
cargo build --release -p cxn-ffi
```

That makes a shared and a static library in `target/release`:

| | shared | static |
|---|---|---|
| Linux | `libcxn_ffi.so` | `libcxn_ffi.a` |
| macOS | `libcxn_ffi.dylib` | `libcxn_ffi.a` |
| Windows | `cxn_ffi.dll` (link `cxn_ffi.dll.lib`) | `cxn_ffi.lib` |

The header is `include/cxn.h`. Everything there is to know about a function is
written next to it.

## Where to start

- `examples/hello.c`: one person says hi to another, in C
- `examples/hello.py`: the same in Python, with nothing to install
- `include/cxn.h`: all of it

## Good to know

- Calls block. Most take a time limit. To wait for several things at once, give
  `cxn_events_socket`, `cxn_listener_socket` or `cxn_datagrams_socket` to
  `poll()`, next to your streams.
- `cxn_connect` returns only once the other side has accepted, so a program that
  talks to itself needs two threads.
- On Linux, writing to a stream that was cut raises `SIGPIPE`, as with any
  socket. Ignore that signal, or use `send()` with `MSG_NOSIGNAL`.
- Datagrams are for games and calls: they arrive soon or not at all. The first
  one to a member can take seconds, so send one before it matters.
- The host has to be reachable: on the same network, through an open port, or
  over Tor. `cxn_open_port` asks the router to open one.

**Early, and not stable.** Functions and structs may change with every version,
so build against the header that came with the library. Nobody outside the
project has reviewed the security. The design, and what it doesn't protect
against, is in [CXN.md](https://github.com/fstrx/commx/blob/main/CXN.md).

License: AGPL-3.0-or-later. A program that links this has to be under a
compatible license. One that can't be may still use the program from `cxn-cli`,
with `cxn map`.
