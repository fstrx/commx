# Repo map

A guide for reading the code. For *what* the protocol is, see [SPEC.md](SPEC.md);
for what it defends against, [SECURITY.md](SECURITY.md). This file is about
*where things are* and *which order to read them in*.

Functions are named rather than given line numbers, so search for them
(`rg 'fn admit'`).

## The big picture

```
                    ┌──────────────┐   newline JSON over a private   ┌──────────────────────────┐
 you ── terminal ──▶│ commx (TUI)  │◀──── unix socket / named pipe ─▶│ commxd (the node daemon) │
                    └──────────────┘        (commx-core::ipc)        │  keys, rooms, peers: RAM │
 you ── Android ───▶  Kotlin UI ── JNI ── commx-android ── in-process ▶  same daemon library     │
                                                                     └────────────┬─────────────┘
                                                                                  │ Noise XX channels
                       ┌──────────────────────────────────────────────────────────┼──────────────────┐
                       ▼                              ▼                           ▼                  ▼
                 other commxd                 browser member              UDP voice path        radio link
                 (TCP or Tor)            (commx-web, WASM, over a          (cxn/udp.rs)     (commx-radio, LoRa
                                          WebSocket the host serves)                         or a UDP simulator)
```

- **One daemon per machine** holds everything secret, in RAM only. UIs are thin
  and hold nothing the daemon can't resend.
- **A room** has one host. The host sequences everything into a signed hash
  chain; members verify every block and nuke the room on any inconsistency.
- **Two layers.** `cxn` is the network: links, invites, who the members are,
  their keys, the chain and the kill switch. It knows nothing about chat.
  `commxd` is what commx puts on top: messages, files, calls, the control
  socket. See "Where the two layers meet" below.
- **Everything shared** (message formats, crypto, the chain) lives in
  `commx-core`, which does no I/O. So the daemon, the browser client and the
  Android app all agree by construction.

## Crates

| crate | what it is | start at |
|---|---|---|
| [`commx-core`](crates/commx-core/src) | Formats, crypto, identities, the chain, memory hygiene. No I/O; also builds to WebAssembly. | `lib.rs`, then `wire.rs` |
| [`cxn`](crates/cxn/src) | The network under a room: encrypted links over TCP or Tor, joining, members, keys, the chain, the kill switch. Meant to be useful without commx one day ([CXN.md](CXN.md)). | `app.rs`, then `node.rs` |
| [`cxn-cli`](crates/cxn-cli/src) | The `cxn` program: a node in the background, commands that talk to it, and the locked browser. | `main.rs`, then `serve.rs` |
| [`cxn-ffi`](crates/cxn-ffi/src) | The C library: `cxn`'s API for programs in other languages. | `include/cxn.h`, then `lib.rs` |
| [`commxd`](crates/commxd/src) | The daemon: messages, files, calls, browser serving, radio handover, the control socket. A library plus a thin `main.rs`. | `lib.rs::run` |
| [`commx`](crates/commx/src) | Terminal UI (ratatui). Talks to commxd over the control socket. | `main.rs::main` |
| [`commx-voice`](crates/commx-voice/src) | Audio: mic → Opus → daemon, daemon → jitter buffer → speakers. Shared by the TUI and Android. | `engine.rs` |
| [`commx-web`](crates/commx-web/src) | A room *member* compiled to WebAssembly for browsers. Sans-I/O: JavaScript moves the bytes. | `member.rs` |
| [`commx-android`](crates/commx-android/src) | JNI bridge: runs the commxd library and voice engine inside the Android app. | `lib.rs::Bridge::start` |
| [`commx-radio`](crates/commx-radio/src) | The text-only radio profile (SPEC §18). A sans-I/O state machine, plus link adapters. | `room.rs`, after `packet.rs` |

Dependencies point one way: `commx-core` ← everything; `cxn`, `commx-radio` ←
`commxd` ← `commx-android`; `commx-voice` ← `commx`, `commx-android`.

## Suggested reading order

1. **[`commx-core/src/wire.rs`](crates/commx-core/src/wire.rs)**: every message nodes send
   each other (`WireMsg`), plus frame padding and the channel-secret derivation.
   Short, and it names everything else.
2. **[`commx-core/src/chain.rs`](crates/commx-core/src/chain.rs)**: `Payload`, `Block`,
   `Chain::append` (host) and `Chain::verify_append` (member). This is the integrity
   core of a room.
3. **[`commx-core/src/identity.rs`](crates/commx-core/src/identity.rs) and
   [`crypto.rs`](crates/commx-core/src/crypto.rs)**: aliases (Ed25519 + X25519), room
   keys, sealed boxes.
4. **[`cxn/src/transport/mod.rs`](crates/cxn/src/transport/mod.rs)**: the Noise
   handshake (`handshake`), with the ML-KEM payloads from
   [`commx-core/src/pq.rs`](crates/commx-core/src/pq.rs) that make it hybrid post-quantum;
   then framing, padding and re-keying (`SecureWriter::send` / `SecureReader::recv`).
5. **[`cxn/src/join.rs`](crates/cxn/src/join.rs)**: the two sides of joining:
   `handle_inbound` (host) and `join` (member). Then `reader_loop` / `writer_task`
   in [`link.rs`](crates/cxn/src/link.rs), which run for the life of a connection.
6. **[`cxn/src/network.rs`](crates/cxn/src/network.rs)**: `Network`, one network
   we're in. `post`, `submitted`, `accept`, `publish`, `member_block`, `apply`,
   `rotate_key`.
7. **[`cxn/src/killswitch.rs`](crates/cxn/src/killswitch.rs)**: `on_wire` (every
   message from a peer lands here), `peer_gone`, `end`, and `tick` (runs every
   second: heartbeats, liveness, sleep detection).
8. **[`cxn/src/app.rs`](crates/cxn/src/app.rs)** and
   **[`commxd/src/state.rs`](crates/commxd/src/state.rs)**: the seam, from both
   sides. `Event`, `App`, `pump`; then `Daemon`, `Chat` and `Room`.
9. **[`cxn/src/tunnel/`](crates/cxn/src/tunnel)**: streams between two members
   that the host carries and can't read ([CXN.md](CXN.md) §5, §6). `mod.rs` is the
   network's side and the relay, `end.rs` the task at each end, `mux.rs` the
   streams, `dgram.rs` datagrams, `direct.rs` links that don't need the host. Not
   switched on in commx yet.
10. **[`cxn/src/api.rs`](crates/cxn/src/api.rs)** and
   [`cxn/src/local/`](crates/cxn/src/local): the API for programs, and the ways in
   for programs that don't know cxn. commx uses neither.
   [`cxn-ffi/src/lib.rs`](crates/cxn-ffi/src/lib.rs) is the same API for C.
11. Pick a feature: messages (`lines.rs`), calls (`call.rs`, `cxn/udp.rs`), files
   (`transfer.rs`, `files.rs`), Tor (`cxn/transport/tor.rs`), browsers (`web.rs` +
   `commx-web`), radio (`radio.rs` + `commx-radio`).

## Where the two layers meet

`Daemon` (commxd) holds a `cxn::engine::Node`, all behind one lock. cxn owns the tasks
that read from peers. When a message comes in, cxn takes the lock and changes the
network, and queues an `Event` for everything the chat should know. `pump` then
hands those to `Daemon::on_event`, in order, before the lock is released. So:

- The chat never runs halfway through a change to the network.
- No client ever sees the network without the chat having caught up.
- commxd changes the network only through `Daemon::change` and `Daemon::room`,
  which pump afterwards. The `node` field is private so that can't be forgotten.

Two of these events are questions or have a deadline:

- `Submitted` (host): a member's payload passed cxn's checks. The chat decides if
  it makes sense (`Room::check`) and answers with `accept` or `refuse`.
- `Unlinked` (host): a member's connection is gone. If they're being removed, that
  happens right after this event, so "they left the call" still arrives while the
  others know who that is.

Messages cxn has no opinion about (file chunks, voice, call presence, the radio
handover) go to `Daemon::on_message`.

## Life of a message

Alice hosts, Bob is a member, Bob types `hi`:

1. **TUI**: `commx/src/main.rs` reads the line, `app.rs::App::submit` turns it into
   `IpcRequest::Send`, written as JSON to the control socket.
2. **Control socket**: `commxd/src/ipc_server.rs::handle` → `Room::send_text`
   (`lines.rs`).
3. **Bob's daemon** encrypts the text under the room key (`Network::encrypt`).
   `Network::post` wraps it in a `Payload` signed by Bob's alias, and sends
   `WireMsg::Submit` to the host over Noise (`Peer::send` → `writer_task` →
   `SecureWriter::send`).
4. **Alice's daemon**: `reader_loop` → `SecureReader::recv` → `Node::on_wire`
   (`killswitch.rs`) → `Network::submitted`. It checks the room, the author's
   signature, and that the author had seen the same history. `Event::Submitted`
   then lets commxd check that the ciphertext decrypts (`Room::check`), and
   `Network::accept` → `publish` → `Chain::append` (seq, prev hash, host signature)
   sends `WireMsg::Block` to everyone.
5. **Each member**: `on_wire` → `Network::member_block` → `Chain::verify_append` (both
   signatures, continuity). Any error means nuke. Then `Event::Block` reaches
   `Room::apply_block`, which decrypts it and pushes a `ChatLine` event back to its UI.

Bob sees his own message only when the host's block comes back, so everyone
sees one order.

## Other flows, and where they live

| flow | path through the code |
|---|---|
| **Create a room** | `IpcRequest::RoomNew` → `Daemon::create_room` (`state.rs`) → `Node::create` → `Node::make_invite`. Invite format: `commx-core/src/invite.rs` (`cx1:` / `cx2:`). |
| **Join (single-use invite)** | Member: `join.rs::join` dials, handshakes, sends `JoinReq` signed over the channel binding. Host: `join.rs::handle_inbound` → `Node::check_join` (token, signature, name, locks and bans), the user's answer if the room asks for it (`ask_approval`), then `Node::admit` seals the room key to the joiner and appends a `Join` block. All in `admit.rs`; `door.rs` limits strangers. |
| **Coming back** | A `--reconnect` member whose connection broke dials again (`join.rs::reconnect`) and sends `Resume`; `admit.rs::resume_member` answers with the blocks it missed. |
| **What's on screen** | `commx-core/src/timeline.rs::Timeline` turns decrypted messages into lines, with replies, reactions, edits, deletes and expiry. The daemon (`lines.rs`) and the browser use the same code. |
| **Join (password invite)** | Same, but `JoinHello` → host proves itself (`Node::pw_hello`) → only then `JoinReqPw` with `invite::password_proof`. |
| **Kill switch** | `killswitch.rs::tick` every second → `tick_one` (heartbeats, timeouts) → `peer_gone` → per kill mode: `end` (everyone) or `Leave` block + `rotate_key` (host-only). `sleep.rs` notices the machine slept past the grace window; commxd's `power.rs` tries to keep it awake. |
| **Drop detection** | Members submit through `Network::submit`, which records the payload's signature in a `commx-core/src/pending.rs::PendingSubmits`. `Network::apply` confirms it when the block comes back; `tick_one` warns for anything still missing after 10 s. The browser does the same in `member.rs`, checking on each host heartbeat. |
| **Nuke** | `Node::end`: signed `WireMsg::Nuke` to members, then the `Network` is dropped, which wipes its keys (`Locked`). `Event::Ended` makes commxd drop the `Chat`: history (`SealedLog`) and file blobs (`files.rs::Blob`'s `Drop`). |
| **Files** | `transfer.rs::send_file` hashes and announces (`Room::announce_file`), then streams chunks on the bulk lane. Receivers: `Room::on_chunk` → `FileEntry::store_chunk` → background hash check → `file_verified`. Blobs at rest: `files.rs`. |
| **Calls** | `call.rs`: `start_call` puts a sealed `CallMeta` (the call key) in the chain. Voice frames: `commx-core/src/voice.rs::seal_frame`. They travel on the TCP media lane or, if live, the UDP path (`cxn/udp.rs`, keyed from the channel secret and ratcheted). Audio I/O: `commx-voice/src/engine.rs`. |
| **Browser member** | `Daemon::screen` sees every connection before the handshake, and `web.rs::sniff` tells HTTP, TLS and peer Noise apart on the one port; browsers arrive as an HTTP WebSocket upgrade. `web.rs::bridge` turns the WebSocket into a byte stream that goes through the normal `handle_inbound`. The browser side is `commx-web/src/member.rs` (same Noise handshake, same chain checks), driven by `web/app.js`. |
| **Tor** | `transport/tor.rs` runs a private tor, one ephemeral onion per room. `Transport::dial` / `Transport::room_endpoint` hide which transport is in use. |
| **Radio handover** | `IpcRequest::Radio` → `radio.rs::radio_handover` sends a signed `RadioGo` → members' `radio_go` check the chain head and clock → `enter_radio` builds a `commx_radio::Radio` and wipes the IP room keys. Afterwards `radio_tick` and `on_radio_packet` drive it, and `pump_radio` turns its events into chat lines. |
| **Aliases at rest** | `commx-core/src/keystore.rs`: Argon2id + XChaCha20-Poly1305, in the `CXK2` format. The only room-independent thing ever written to disk. |
| **Memory hygiene** | `commx-core/src/secmem.rs`: `Locked<N>` (mlock'd, wiped on drop), `SealedLog` (history encrypted in RAM), `ZeroizingAlloc` (wipes every freed heap block), `harden_process` (no core dumps or ptrace). |

## The radio crate (`commx-radio`)

Read in this order:

1. [`packet.rs`](crates/commx-radio/src/packet.rs): `Header`, `HourKeys::seal` / `open`
   (tag, masked header, AEAD, size classes), `EpochChain` (the hourly ratchet).
2. [`room.rs`](crates/commx-radio/src/room.rs): `Radio`. Its public surface is small:
   `new`, `send_text`, `on_packet`, `tick`, `poll_transmit`, `poll_event`,
   `shutdown`. Inside:
   - `build` makes each packet type;
   - `on_packet` dispatches to `on_msg` / `on_order` / `on_beat` / `on_repair` /
     `on_remove` / `on_rekey` / `on_nuke`;
   - `apply_order` and `check_claim` are the chain and equivocation checks;
   - `remove` + `resend_rekey` handle re-keying;
   - `die` wipes everything.
3. [`airtime.rs`](crates/commx-radio/src/airtime.rs): LoRa time on air and the
   one-hour budget.
4. [`link.rs`](crates/commx-radio/src/link.rs) and [`kiss.rs`](crates/commx-radio/src/kiss.rs):
   the link options and the `udp:` simulator. [`rnode.rs`](crates/commx-radio/src/rnode.rs):
   the serial device, including checks, pacing and reconnecting.
   [`compress.rs`](crates/commx-radio/src/compress.rs): short texts, shorter.
5. [`tests/sim.rs`](crates/commx-radio/tests/sim.rs): a whole simulated channel (loss,
   hidden nodes, clock skew) driving several `Radio`s. It's the best way to see
   the protocol run.

## Trust boundaries (where to look hardest)

Untrusted bytes enter at these points. Each is wrapped in `cxn::engine::supervise::contain`, so
a panic costs at most one room, never the daemon.

| boundary | entry point | what guards it |
|---|---|---|
| Network, before auth | `cxn/join.rs::handle_inbound`, `web.rs::sniff` / `read_head` | `cxn/door.rs` (64 connections, 8 per address), handshake timeouts, frame size limits |
| Tunnels (off in commx) | `cxn/tunnel/mod.rs::on_tunnel` (host), `end.rs` and `mux.rs::on_frame` (ends) | credit and tunnel limits per member, sender's key taken from the link; between the ends: own handshake, signatures, compared member lists |
| Datagrams (off in commx) | `cxn/tunnel/dgram.rs::on_dgram` (host), `Dgrams::open` (ends) | only along a tunnel that exists, bytes per second per member, sizes and lifetimes that exist; between the ends: AEAD, replay window, ratchet |
| C programs (not in commx) | every function in `cxn-ffi/src/lib.rs` | null, UTF-8 and size checks, panics become codes; streams are handed over through a private loopback connection |
| Direct links (off in commx) | `cxn/tunnel/direct.rs::admit` (incoming), `heard` (what a member says) | tickets that work once and for one member, then the tunnel handshake; limits on which addresses a member can send us to, and how often |
| Local ports (not in commx) | `cxn/local/guard.rs`, then `socks.rs`, `web.rs`, `udp.rs` | the operating system says who owns the other end; only cxn names lead anywhere |
| Noise channel | `cxn/noise.rs`, `cxn/transport/mod.rs::handshake` | prologue `commx-noise-v4`, exact payload lengths, ML-KEM key validation |
| Peer messages | `cxn/killswitch.rs::on_wire`, then `Daemon::on_message` | per-member rate limit (`Network::submitted`), signature and chain checks, bounded queues (`Peer::send`) |
| UDP datagrams | `cxn/udp.rs::on_datagram` → `UdpPath::open` | path id lookup, AEAD, ratchet window |
| Radio packets | `commx-radio/src/room.rs::on_packet` | tag, AEAD, replay window, signatures/MACs, padding checks |
| Peer-chosen text | `commx-core/src/text.rs` (`clean`, `safe_file_name`) | strips control and bidi characters; file names become one safe component |
| Local control socket | `commx-core/src/local_ipc.rs` | 0600 socket plus peer-UID check (unix), owner-only pipe (Windows) |

## Tests

| file | what it covers |
|---|---|
| [`crates/cxn/src/tunnel/tests.rs`](crates/cxn/src/tunnel/tests.rs) | Tunnels: a host that drops, repeats, reorders, replays, forges, impersonates or lies about members; members that ignore limits; random frames. |
| [`crates/cxn/src/tunnel/tests/dgram.rs`](crates/cxn/src/tunnel/tests/dgram.rs) | Datagrams: a host that drops, repeats, alters or redirects them, members who flood, keys that move on, with UDP and without. |
| [`crates/cxn/src/tunnel/tests/direct.rs`](crates/cxn/src/tunnel/tests/direct.rs) | Direct links: only if both want one, what's left when one breaks, stolen tickets, members who send us somewhere else. |
| [`crates/cxn/tests/network.rs`](crates/cxn/tests/network.rs) | Networks with no chat on them, several nodes in one process: one order for all, the kill modes, and the order things are said in when someone leaves. |
| [`crates/cxn/tests/programs.rs`](crates/cxn/tests/programs.rs) | The API, and ordinary programs on both ends: what gets through, what's refused, and that a cut never looks like the end. |
| [`crates/cxn-cli/tests/`](crates/cxn-cli/tests) | The real program: the example from CXN.md, over Tor (ignored), as another user (ignored, in CI), and a hostile website in a real browser (ignored, in CI). |
| [`crates/cxn-ffi/tests/`](crates/cxn-ffi/tests) | The C library, from C (also under AddressSanitizer, in CI), C++ and Python, and that the header matches the code. |
| [`crates/commxd/tests/rooms.rs`](crates/commxd/tests/rooms.rs) | End to end with real `commxd` processes: kill modes, SIGKILL/SIGSTOP drops, files, calls (UDP and TCP), Tor, IPv6, fault containment, password invites, radio handover. |
| [`crates/commxd/tests/features.rs`](crates/commxd/tests/features.rs) | Kicks, approval, replies and edits, expiry, reconnecting, photos, aliases. |
| [`crates/commxd/tests/hostile.rs`](crates/commxd/tests/hostile.rs) | A member who skips every local check (debug-only requests), and strangers at the door. |
| [`crates/commxd/tests/bench.rs`](crates/commxd/tests/bench.rs) | Speed of joins, messages to 50 members, and files. Run by hand. |
| [`crates/commx-core/tests`](crates/commx-core/tests) | Damaged input for every decoder, random rooms with tampering, and the test vectors of SPEC §17. |
| [`fuzz/`](fuzz) | cargo-fuzz targets for the same decoders. CI runs each for a minute. |
| [`crates/commx-web/tests/member.rs`](crates/commx-web/tests/member.rs) | The browser member, run natively against an in-process commxd. |
| [`crates/commx-radio/tests/sim.rs`](crates/commx-radio/tests/sim.rs) | The radio profile on a simulated lossy channel. |
| `#[cfg(test)]` modules | Unit tests next to the code they test (crypto, chain, padding, transport handshake and re-keying, UDP ratchet, KISS framing, airtime). |

Run everything with `cargo test --workspace`. CI also runs
`cargo clippy --workspace --all-targets -- -D warnings` on Linux, macOS and
Windows ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## Outside `crates/`

| path | what |
|---|---|
| [`android/`](android) | The Android app: Kotlin/Compose UI (`ui/App.kt`), a foreground service that keeps the daemon alive (`CommxService.kt`), and the JNI glue (`NativeBridge.kt`). `build-rust.sh` cross-compiles `commx-android`. |
| [`web/`](web) | Static browser client: `app.js` (WebSocket ↔ WASM member, rendering), `audio.js` (mic and playback), `build.sh` (wasm-bindgen build). |
| [`dist/`](dist) | Run commxd as a service: launchd plist (macOS), systemd unit (Linux), Windows installer script. |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Tests on three OSes, browser client, dependency check, Miri, ThreadSanitizer, fuzzing, the Android APK, and on `v*` tags a release with checksums and build provenance. |
| [`docs/`](docs) | [What commx protects you from](docs/what-commx-protects.md), for people who don't read specs. |
