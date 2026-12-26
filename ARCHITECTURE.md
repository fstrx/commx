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
                 (TCP or Tor)            (commx-web, WASM, over a        (commxd/udp.rs)    (commx-radio, LoRa
                                          WebSocket the host serves)                         or a UDP simulator)
```

- **One daemon per machine** holds everything secret, in RAM only. UIs are thin
  and hold nothing the daemon can't resend.
- **A room** has one host. The host sequences everything into a signed hash
  chain; members verify every block and nuke the room on any inconsistency.
- **Everything shared** (message formats, crypto, the chain) lives in
  `commx-core`, which does no I/O. So the daemon, the browser client and the
  Android app all agree by construction.

## Crates

| crate | what it is | start at |
|---|---|---|
| [`commx-core`](crates/commx-core/src) | Formats, crypto, identities, the chain, memory hygiene. No I/O; also builds to WebAssembly. | `lib.rs`, then `wire.rs` |
| [`commxd`](crates/commxd/src) | The node: networking, rooms, kill switch, files, calls, Tor, browser serving, radio handover. A library plus a thin `main.rs`. | `lib.rs::run` |
| [`commx`](crates/commx/src) | Terminal UI (ratatui). Talks to commxd over the control socket. | `main.rs::main` |
| [`commx-voice`](crates/commx-voice/src) | Audio: mic → Opus → daemon, daemon → jitter buffer → speakers. Shared by the TUI and Android. | `engine.rs` |
| [`commx-web`](crates/commx-web/src) | A room *member* compiled to WebAssembly for browsers. Sans-I/O: JavaScript moves the bytes. | `member.rs` |
| [`commx-android`](crates/commx-android/src) | JNI bridge: runs the commxd library and voice engine inside the Android app. | `lib.rs::Bridge::start` |
| [`commx-radio`](crates/commx-radio/src) | The text-only radio profile (SPEC §18). A sans-I/O state machine, plus link adapters. | `room.rs`, after `packet.rs` |

Dependencies point one way: `commx-core` ← everything; `commx-radio` ←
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
4. **[`commxd/src/transport/mod.rs`](crates/commxd/src/transport/mod.rs)**: the Noise
   handshake (`handshake`), with the ML-KEM payloads from
   [`commx-core/src/pq.rs`](crates/commx-core/src/pq.rs) that make it hybrid post-quantum;
   then framing, padding and re-keying (`SecureWriter::send` / `SecureReader::recv`).
5. **[`commxd/src/net.rs`](crates/commxd/src/net.rs)**: the two sides of joining:
   `handle_inbound` (host) and `join` (member). Then `reader_loop` / `writer_task`,
   which run for the life of a connection.
6. **[`commxd/src/state.rs`](crates/commxd/src/state.rs)**: `Daemon` and `Room`.
   `send_text`, `host_submit`, `publish`,
   `member_block`, `apply_block`, `rotate_key`.
7. **[`commxd/src/killswitch.rs`](crates/commxd/src/killswitch.rs)**: `on_wire` (every
   message from a peer lands here), `peer_gone`, `nuke`, and `tick` (runs every
   second: heartbeats, liveness, sleep detection).
8. Pick a feature: calls (`call.rs`, `udp.rs`), files (`files.rs`), Tor
   (`transport/tor.rs`), browsers (`web.rs` + `commx-web`), radio (`radio.rs` +
   `commx-radio`).

## Life of a message

Alice hosts, Bob is a member, Bob types `hi`:

1. **TUI**: `commx/src/main.rs` reads the line, `app.rs::App::submit` turns it into
   `IpcRequest::Send`, written as JSON to the control socket.
2. **Control socket**: `commxd/src/ipc_server.rs::handle` → `Room::send_text`
   (`state.rs`).
3. **Bob's daemon** encrypts the text under the room key (`RoomKey::encrypt`),
   wraps it in a `Payload` signed by Bob's alias (`Payload::new`), and sends
   `WireMsg::Submit` to the host over Noise (`Peer::send` → `writer_task` →
   `SecureWriter::send`).
4. **Alice's daemon**: `reader_loop` → `SecureReader::recv` → `Daemon::on_wire`
   (`killswitch.rs`) → `Room::host_submit`. It checks the room, author signature
   that the author had seen the same history, and that the ciphertext
   decrypts, then `Room::publish` → `Chain::append` (seq,
   prev hash, host signature) and sends `WireMsg::Block` to everyone.
5. **Each member**: `on_wire` → `Room::member_block` → `Chain::verify_append` (both
   signatures, continuity). Any error means nuke. Then `apply_block` decrypts and
   pushes a `ChatLine` event back to its UI.

Bob sees his own message only when the host's block comes back, so everyone
sees one order.

## Other flows, and where they live

| flow | path through the code |
|---|---|
| **Create a room** | `IpcRequest::RoomNew` → `Daemon::create_room` (`state.rs`) → `Daemon::make_invite`. Invite format: `commx-core/src/invite.rs` (`cx1:` / `cx2:`). |
| **Join (single-use invite)** | Member: `net.rs::join` dials, handshakes, sends `JoinReq` signed over the channel binding. Host: `net.rs::handle_inbound` → `Daemon::check_join` (token, signature, name, locks and bans), the user's answer if the room asks for it (`ask_approval`), then `Daemon::admit` seals the room key to the joiner and appends a `Join` block. All in `admit.rs`; `door.rs` limits strangers. |
| **Coming back** | A `--reconnect` member whose connection broke dials again (`net.rs`) and sends `Resume`; `admit.rs::resume_member` answers with the blocks it missed. |
| **What's on screen** | `commx-core/src/timeline.rs::Timeline` turns decrypted messages into lines, with replies, reactions, edits, deletes and expiry. The daemon (`lines.rs`) and the browser use the same code. |
| **Join (password invite)** | Same, but `JoinHello` → host proves itself (`Daemon::pw_hello`) → only then `JoinReqPw` with `invite::password_proof`. |
| **Kill switch** | `killswitch.rs::tick` every second → `tick_room` (heartbeats, timeouts) → `peer_gone` → per kill mode: `nuke` (everyone) or `Leave` block + `rotate_key` (host-only). `power.rs` notices the machine slept past the grace window. |
| **Drop detection** | Members submit through `Room::submit`, which records the payload's signature in a `commx-core/src/pending.rs::PendingSubmits`. `apply_block` confirms it when the block comes back; `tick_room` warns for anything still missing after 10 s. The browser does the same in `member.rs`, checking on each host heartbeat. |
| **Nuke** | `Daemon::nuke`: signed `WireMsg::Nuke` to members, then the `Room` is dropped. Dropping it wipes keys (`Locked`), history (`SealedLog`) and file blobs (`files.rs::Blob`'s `Drop`). |
| **Files** | `net.rs::send_file` hashes and announces (`Room::announce_file`), then streams chunks on the bulk lane. Receivers: `Room::on_chunk` → `FileEntry::store_chunk` → background hash check → `file_verified`. Blobs at rest: `files.rs`. |
| **Calls** | `call.rs`: `start_call` puts a sealed `CallMeta` (the call key) in the chain. Voice frames: `commx-core/src/voice.rs::seal_frame`. They travel on the TCP media lane or, if live, the UDP path (`udp.rs`, keyed from the channel secret and ratcheted). Audio I/O: `commx-voice/src/engine.rs`. |
| **Browser member** | `web.rs::sniff` tells HTTP, TLS and peer Noise apart on the one port; browsers arrive as an HTTP WebSocket upgrade. `web.rs::bridge` turns the WebSocket into a byte stream that goes through the normal `handle_inbound`. The browser side is `commx-web/src/member.rs` (same Noise handshake, same chain checks), driven by `web/app.js`. |
| **Tor** | `transport/tor.rs` runs a private tor, one ephemeral onion per room. `Net::dial` / `Net::room_endpoint` hide which transport is in use. |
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

Untrusted bytes enter at these points. Each is wrapped in `supervise::contain`, so
a panic costs at most one room, never the daemon.

| boundary | entry point | what guards it |
|---|---|---|
| Network, before auth | `net.rs::handle_inbound`, `web.rs::sniff` / `read_head` | `door.rs` (64 connections, 8 per address), handshake timeouts, frame size limits |
| Noise channel | `transport/mod.rs::handshake` | prologue `commx-noise-v4`, exact payload lengths, ML-KEM key validation |
| Peer messages | `killswitch.rs::on_wire` | per-member rate limit (`allow_submit`), signature and chain checks, bounded queues (`Peer::send`) |
| UDP datagrams | `udp.rs::on_datagram` → `UdpPath::open` | path id lookup, AEAD, ratchet window |
| Radio packets | `commx-radio/src/room.rs::on_packet` | tag, AEAD, replay window, signatures/MACs, padding checks |
| Peer-chosen text | `commx-core/src/text.rs` (`clean`, `safe_file_name`) | strips control and bidi characters; file names become one safe component |
| Local control socket | `commx-core/src/local_ipc.rs` | 0600 socket plus peer-UID check (unix), owner-only pipe (Windows) |

## Tests

| file | what it covers |
|---|---|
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
