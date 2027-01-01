# Security

commx is unaudited by third parties. This file records the internal review and the limits we know about. For a short version without the jargon, read [docs/what-commx-protects.txt](docs/what-commx-protects.txt).

## Reporting a vulnerability

Please don't open a public issue. Use **Report a vulnerability** on the repository's [Security tab](https://github.com/fstrx/commx/security/advisories/new), which only the maintainer can read. Say which version, what an attacker needs, and what they gain; a failing test is the best report there is. There's no bounty.

## Threat model

**In scope:**
- **Network observers.** They can't see content, and frames are padded to a few sizes so message lengths don't show. With Tor they can't see who talks to whom. Timing and volume still show.
- **Someone who records traffic and later seizes a running node.** Channel keys re-key every 64 frames and UDP and radio keys ratchet forward, so recorded traffic older than a few minutes (an hour or so on radio) stays sealed. Messages still on the node's screen are, of course, exposed.
- **Non-member peers.** They can't join without an invite and can't read or inject anything.
- **A malicious member.** They can't forge others' messages, can't make the host accept undecryptable or oversized data, and are rate-limited in everything the host relays. The host can remove and ban them. They *can* keep what they were shown, and end an `any-member` room by leaving.
- **A malicious host.** The host can't forge, edit, reorder or replay messages, show people different histories, or tell them different room settings, without members detecting it and nuking the room. If it drops a member's message, that member is warned (see Known limits).
- **Someone who later gets your disk.** Saved aliases are passphrase-encrypted. Blobs are ciphertext whose keys only ever lived in RAM.
- **Someone who dumps a running process's memory.** History is sealed in RAM and freed memory is wiped.

**Out of scope:**
- **A friend who decides to leak.** Nukes are cooperative; a modified client or a screenshot keeps anything.
- **Malware running as your user while commx is open.** It can drive the daemon over the local control channel or read the screen.
- **Root or kernel compromise.**
- **The host learning room metadata.** The host sees who is in the room and when people talk. It can read messages too, as a member.
- **Size-bucket leakage.** Blob padding hides exact file sizes, not the size bucket.

## Radio profile (experimental)

`--radio` rooms (SPEC §18) are a prototype. The RNode adapter hasn't been tested on hardware, and the profile hasn't been reviewed outside this project.

- **On the air:** content, sender, packet type and counters are encrypted or masked, and every packet is one of four sizes. Keys ratchet hourly and old ones are erased, so a radio seized later can't read traffic from more than an hour or two before.
- **Location and timing:** any transmitter can be direction-found, and packets go out when people type.
- **Forged packets don't end the room.** Everyone with the room key can make packets in anyone's name, including someone removed a moment ago. Those are dropped with a warning. (Before this, a removed member could destroy the room.)
- **A current member can still end it**, by *signing* a claim to a chain the others don't have: that is also how a lying host is caught. The host removes such a member when its room is `host-only`, but other members who hear the claim first may already have nuked.
- **Region presets are a starting point.** `region=` keeps you inside one band's usual limits. The rules where you are may differ, and you answer for what you transmit.
- **Legal:** only for licence-free bands. Amateur bands forbid encryption.

## Internal audit (October 2026)

Findings from reviewing the MVP, all fixed in commit `5a48646` unless noted. Regression tests live in `crates/commxd/tests/rooms.rs`.

| id | severity | finding | fix |
|---|---|---|---|
| H1 | high | Peer send queues were unbounded and members weren't rate-limited. One member could flood the host, which fanned every message out to all members, until it ran out of memory. | Bounded queues; a peer that can't keep up is dropped. Token bucket of 5 msg/s with a burst of 20 per member. |
| H2 | high | No cap on unauthenticated connections. Anyone who could reach the port could exhaust tasks and file descriptors. | At most 32 connections in the handshake/join phase; extras are shed. |
| M1 | medium | A custom `--socket` chmodded an existing parent directory and deleted any non-socket file at the socket path. | Only missing parents are created. Only stale *sockets* are removed. |
| M2 | medium | Remote room names, aliases and message text weren't sanitized. That allowed terminal escape injection (in `commx nuke` output) and bidi/zero-width spoofing. | Control and formatting characters are replaced at the daemon's trust boundary. Names are validated. |
| M3 | medium | Duplicate display names were allowed in a room, so one member could impersonate another. | The host rejects duplicate names, case-insensitively. Fingerprints are shown on join. |
| M4 | medium | Argon2 used library defaults (19 MiB, t=2), and the parameters weren't stored in the file, so they could never be raised. | Format `CXK2`: 64 MiB, t=3, with parameters stored in an authenticated header. |
| M5 | medium | Plaintext lingered in memory: history, IPC buffers and freed heap. | Fixed in `6e2c1a8`: sealed history, zero-on-free allocator, locked keys. Checked with a memory dump. |

## Internal audit #2 (October 2026, v0.1.0 → v0.2.0)

This covers everything since the first audit: memory hardening, Tor, files, Windows, voice, UDP and fault containment. **Both findings affect v0.2.0 and are fixed after it. Upgrade.**

| id | severity | finding | fix |
|---|---|---|---|
| H3 | high | **Path traversal on `/save`.** A malicious room member could announce a file named e.g. `../.ssh/authorized_keys` or `../Library/LaunchAgents/x.plist`. Receivers only stripped control characters, and `/save` joined the name onto Downloads, so the victim's daemon would create attacker-controlled files anywhere the user could write. That's persistence or code execution. | Received names are reduced to one safe path component at the trust boundary. Separators from every OS are handled; dot files, reserved names and over-long names are defused. `/save` independently refuses any path not directly inside the chosen directory, and opens with `O_NOFOLLOW`. An end-to-end test plays the malicious sender, and it fails on the old code. |
| M6 | medium | **DNS leak in Tor mode.** Joining a room always ran a system DNS lookup on the invite address, meant for the UDP fast path that Tor mode doesn't use. On Linux/glibc and Windows that sends a cleartext query for the room's `.onion` to the resolver. Observers could then see which IPs join the same room. | The lookup now runs only when the UDP path is on. `.onion` names are never handed to the system resolver in any mode. |

## Internal audit #3 (November 2026, v0.5.0 → v0.6.0)

Reviewing what a captured packet, or a node seized mid-session, gives away. **M7 affects every version up to v0.5.0. v0.6.0 changes the channel protocol, so every node in a room must upgrade together.**

| id | severity | finding | fix |
|---|---|---|---|
| M7 | medium | **UDP path keys were computable by an eavesdropper.** The UDP voice path was keyed from the Noise handshake hash, which isn't secret: anyone who recorded the TCP handshake (someone on the same Wi-Fi, mesh or ISP path) could derive it. Audio stayed sealed under the call key, but they could read each datagram's room id, call id and speaker key, and forge authenticated pings. A forged ping set the host's idea of the member's UDP address, which blackholed that member's voice and let pongs be reflected at third parties. Tor mode never had UDP and wasn't affected. | Each side now puts 32 random bytes in its encrypted handshake payload. The UDP path is keyed from a secret derived from both, which never appears on the wire. |
| L1 | low | **No forward secrecy inside a session.** A Noise session kept one cipher key per direction for as long as the connection lived, and the UDP key never changed, so memory taken from a running node opened every recorded frame of its current sessions. | Noise re-keys each direction every 64 frames (≤ ~5 min idle). UDP keys ratchet every 512 datagrams or 30 s, and old keys are erased. |

Also new in this round: every frame is padded to a few fixed sizes (manual → Network), and the radio profile gained hourly key ratchets and fixed packet sizes.

## Post-quantum (v0.7.0)

**Breaking change: every node in a room must run v0.7.0 or later.** The channel handshake changed (prologue `commx-noise-v3`), and older nodes fail it with a version error.

- **What's protected:** traffic recorded today against decryption by a future quantum computer ("harvest now, decrypt later"). Every connection's keys now come from X25519 *and* ML-KEM-768, so breaking one isn't enough.
  - Room keys are still sealed with X25519, but those boxes only ever travel inside a hybrid channel.
  - The UDP voice keys come from the hybrid channel secret.
  - Radio pairwise keys used to be derived from the two aliases' static X25519 keys. They're now random per member and handed out over the hybrid channel at handover.
- **Not covered:** authentication. Ed25519 still signs everything, so a quantum computer that exists *during* a room could impersonate someone. One built later gains nothing from old signatures. ML-DSA signatures are the planned next step.
- **Implementation:** ML-KEM-768 from Cryspen's `libcrux-ml-kem`, which is formally verified for correctness and panic freedom. The browser member runs the same handshake in WebAssembly. A peer that skips the ML-KEM payloads is refused, so there's no downgrade to X25519 only.

## Protocol v4 (v0.8.0)

**Breaking change: every node in a room must run v0.8.0 or later.** Older nodes fail the handshake.

- **One history for everyone.** Every message signs what its author had seen, so a host that shows people different histories is caught by the first message that crosses the split. The same check stops the host from replaying old signed messages.
- **One set of rules for everyone.** Signatures cover the room settings, so a host can't tell one member "host-only" and another "any-member".
- **Shorter-lived room keys.** They rotate every hour or 1000 messages, not only when someone leaves, and sealed keys are bound to their room and epoch.
- **Fresh connection keys.** Each connection has its own Noise key, and each room's onion address answers only for that room, so two rooms on one node can't be linked by probing.
- **Onion addresses need a key.** It's in the invite. Someone who only learns the address can't connect.
- **Photos lose their metadata** (place, camera, time, thumbnail) before they're sent: JPEG, PNG and WebP. What a file is, is decided by its contents, not its name. HEIC, TIFF, raw and video files, photos over 64 MiB and damaged ones can't be cleaned, so they aren't sent unless you say so (`/send --as-is`). Documents can have metadata too; commx doesn't look for it.

## Fault containment

A daemon crash is a denial of service against every room on that node, since the kill switch nukes them all. So the daemon treats "a peer can crash me" as a security bug:
- Peer-controlled counters are checked: chain sequence numbers and key epochs. A hostile host sending `next_seq = u64::MAX` used to overflow.
- Every peer/room/IPC boundary contains panics, and core loops are supervised. See [manual → Reliability](MANUAL.txt).
- Release builds switched from `panic = "abort"` to `"unwind"`. Under abort, any panic killed the daemon outright and skipped the destructors that wipe keys.

## Android

- **No control socket.** The daemon runs inside the app, and the UI talks to it over an in-process pipe, so no other app can find or connect to a control endpoint. Voice frames never enter the JVM.
- **Private storage, no backups.** Data lives in the app-private `filesDir`, and backups are disabled (`allowBackup=false` plus data-extraction rules that exclude everything).
- **Screen and notification.** `FLAG_SECURE` is set on the window. The notification is `VISIBILITY_SECRET` and carries no room names or content.
- **Limit: JVM strings can't be wiped.** Message text the UI displays lives in JVM strings until garbage collection. The Rust side (keys, sealed history, IPC buffers) keeps its memory hardening.
- **Limit: no Tor yet on Android.** Peers see your IP, as in desktop direct mode.
- **Invite links.** `commx:` links and QR codes read by the camera app open commx, which asks before joining. The camera app sees the invite, and another installed app could claim the same link type. For a sensitive room, type or paste the code.
- **Battery saving.** Android may stop the app, which ends your rooms like any other drop. commx warns when it isn't exempt, and says at the next start if that's what happened.
- **Files** go through the system's picker as open files; commx makes no unencrypted copy of its own.
- **Limit: signing.** Builds without a release key are signed with a throwaway debug key. Only install APKs from the official release page.

## Web client

- **Who you trust is unchanged, mostly.** The page and its WebAssembly come from the room's host, which already sees the room as a member. There's no third-party server, and the browser still checks the host's identity key from the invite inside the Noise channel.
- **Limit: page code over plain http** (`--web-http`; HTTPS is the default). An active network attacker between browser and host can modify the code before it runs. That defeats everything the code does, including encryption. Use HTTPS, a trusted LAN/VPN, or the room's onion in Tor Browser, where the onion address authenticates the server.
- **HTTPS is only as good as the fingerprint check.** The certificate is self-signed, made fresh in RAM each run, and never written to disk. Browsers can't tell it from an attacker's self-signed certificate, so the friend has to compare the SHA-256 shown with the host's invite against the browser's certificate details before clicking through the warning. Plain http on such a port only redirects to https and never serves the client.
- **Hardened HTTP surface.**
  - Only a fixed list of files is served; no request path ever reaches the filesystem.
  - Strict CSP: no inline script, no remote origins, `connect-src` limited to the page's own origin (named explicitly for Safari).
  - `no-referrer`, `nosniff`, `frame-ancestors 'none'`, `no-store`.
  - WebSocket upgrades must be same-origin.
- **Untrusted text is never parsed as HTML.** It's only assigned via `textContent`.
- **Limit: browser memory can't be hardened.** JavaScript strings can't be wiped. On nuke, the page drops everything it displayed. Received files sit decrypted in WebAssembly memory, which is wiped when the room ends. A file you save becomes an ordinary download, and a decoded call's audio passes through the browser's audio stack.
- **Microphone.** Allowed only for the page's own origin (`Permissions-Policy: microphone=(self)`) and only while you're in a call. Muting sends silent frames, not nothing, so the host and network can't see when you talk.

## Known limits

- **Invites are bearer tokens.** `cx1:` invites are single use and last 10 minutes, but anyone who intercepts one first can join. Check the fingerprints shown on join.
- **Password invites (`cx2:`).** These are reusable until the room ends or is revoked, and need the code plus the password.
  - **Offline guessing:** the password-derived proof is bound to the Noise channel. It's only sent after the host proves its alias on that channel, so an interceptor learns nothing to guess against offline. The host itself holds the Argon2id key, as it would hold any password it sets.
  - **Online guessing:** limited to 5 wrong passwords per 10 minutes from one address (or one IPv6 /64), after which the invite pauses for that address, and to 20 from everywhere together, after which it pauses for everyone. Over Tor addresses can't be told apart, so 5 is the limit for everyone. A weak password can still fall to patient online guessing, so use a real passphrase. The flip side: someone who has the code but not the password can keep the invite paused, over Tor or from four addresses. If that happens, make a new one (`/invite pw`).
  - **Who joined:** anyone with both can join any number of times, as a fresh alias each time. Watch the join lines and fingerprints, and revoke when done.
- **Reconnecting is a choice.** By default a broken connection is a drop. With `/room new --reconnect`, members have the grace time to come back, so for that long nobody can tell a lost connection from a seized device. The room says when it's on.
- **Deleting is a request.** `/delete`, `/edit` and disappearing messages work on honest clients. A modified one keeps everything.
- **Bans are only as strong as the door.** A new alias is free. Combine `/ban` with `/room lock` or `--approve`.
- **The screen lock hides, it doesn't encrypt.** `/hide` asks for a PIN before showing content again. The daemon still has the keys, and anyone who can run programs as you can ask it.
- **The clipboard** is cleared 60 s after copying from commx where the terminal allows it. A clipboard manager may have kept a copy. The Android app clears it after 60 s too, if it still holds what commx put there; but Android shows the clipboard only to the app in front, so if you switched to another app, that happens when you come back to commx.
- **Dropped messages are flagged, not prevented.** A host can discard a member's valid message, file or call. The author gets a warning when it hasn't come back within 10 s; other members see nothing, and the host's own rate limit (5/s, burst 20) looks the same. An honest host says why it refuses a message.
- **Voice frames aren't signed per sender.** They're authenticated as "someone holding the call key". A malicious participant, or the host, could inject audio attributed to someone else. Chat messages and files *are* signed. Per-frame signatures would roughly double call bandwidth.
- **UDP fast path (direct mode only).**
  - Each connection's UDP datagrams are encrypted and authenticated with per-direction keys derived from a secret only the two ends hold, ratcheted forward every 30 s (see M7).
  - Unauthenticated datagrams get no reply, and ping and pong are the same size, so the socket can't be used for amplification or aimed at third parties.
  - The host learns a member's UDP address only from that member's authenticated pings.
  - UDP is never used in Tor mode.
- **The host relays every call frame.** As a room member it can listen if it joins, and it sees who's in the call. Frame sizes and timing reveal nothing about speech.
- **Windows is compile-checked here and tested in CI,** but hasn't had hands-on testing yet.
- **Tor mode stores tor's consensus/guard cache** in `<data-dir>/tor`. That reveals commx used Tor, but nothing about rooms.
- **Exported files (`/save`) are plaintext** and outside commx's control.
