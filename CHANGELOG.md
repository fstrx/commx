# Changelog

## Unreleased

- **cxn from C:** the new library `cxn-ffi`, for C and every language that can call it. Streams are ordinary sockets. [Its README](crates/cxn-ffi/README.txt) says how to build and use it.
- **For Rust programs:** `Stream::into_socket`, for code that wants a `std::net::TcpStream`.

## 0.9.0

commx itself changed little. This release is mostly about cxn, the network layer under it, which is now a program and a library of its own.

Rooms work with 0.8.0 and 0.9.0 mixed. Nothing here has been reviewed by anyone outside the project, and cxn hasn't been tried between two real machines yet.

### commx

- When someone leaves or a room ends, the others now reliably hear the reason. Before, that last message could get lost, and it looked like a dropped connection.
- Windows: `commx` no longer thinks that `commxd` isn't running when two programs talk to it at the same moment.
- The host's status counts someone as soon as it says that they joined.

### cxn

Small private networks between people who trust each other, to share what runs on your machine without putting it on the internet. The downloads below don't include it. Install it with `cargo install cxn-cli`; [its README](crates/cxn-cli/README.md) shows how to use it, and [CXN.md](CXN.md) has the design and what it doesn't protect against.

New since 0.8.1 on crates.io:

- **Games and calls:** `cxn expose 27015 --udp` and `cxn map bob.lounge:27015 --udp` carry UDP. What has waited too long is thrown out instead of delivered late; `--life` sets how long. It needs 0.9.0 at both ends and at the host. Everything else works with 0.8.1 in the same network.
- If you forward a port to host a network, forward it for UDP as well as TCP. Without UDP, games work, but not well while something else is being sent.
- **For Rust programs:** `Net::datagrams`, `Net::expose_udp` and `Net::forward_udp`. On Windows, nodes listen on IPv4 by default, which is the address that invites hold.
- **Breaking for Rust programs:** `Gone` in `cxn` and `WireMsg` in `commx-core` have new variants.

## 0.8.0

**Breaking: everyone in a room has to upgrade.** 0.8.0 speaks protocol version 4 and can't talk to 0.7.0 or older. Saved aliases keep working.

If joining fails with "decrypt error" on 0.7.0, or with a message about an unreadable invite on 0.8.0, one of you still has the old version. `commx --version` works from 0.8.0 on.

commx still hasn't been reviewed by anyone outside the project. The radio mode has only been run on simulated radios.

### Security

These problems affect 0.7.0 and older, so please upgrade:

- A member could end the whole room by sending a file chunk of the wrong size, or disconnect everyone with one oversized message.
- In radio rooms, someone who had just been removed could end the room with a forged packet.
- Idle strangers could use up the host's connection slots and keep friends from joining. There's now a limit per address.
- The Noise library we use had a flaw in handling bad handshake input (RUSTSEC-2026-0626). It's updated, with several other dependencies.

And the protocol itself got stricter:

- A host that shows people different versions of the conversation, or replays old messages, gets caught.
- A host can't tell members different rules about when the room ends.
- You're told when the host doesn't pass on something you sent.
- Room keys change every hour or 1000 messages, not only when someone leaves.
- Every connection has its own key, and a room's onion address only works with the key in the invite.
- Place, camera and time are removed from JPEG, PNG and WebP photos before they're sent.

### New

- **For hosts:** kick, ban and lock, letting people in by hand (`--approve`), invites for several people or with a time limit, disappearing messages (`--ttl`), and rooms that survive a short disconnect (`--reconnect`).
- **Messages:** replies, reactions, edits and deletes. Deleting is a request: a modified client can keep the message.
- **Safety numbers:** `/verify` gives two people one number to compare.
- **Terminal app:** a proper input line with history and completion, search, QR codes for invites, light and plain themes, `/hide` behind a PIN, and `/doctor` to find setup problems.
- **Scripting:** `commx join`, `send`, `tail` and `status`.
- **Calls:** lost audio is filled in, there's a noise gate and automatic volume, and you can set the volume per person. People who join late can join a running call.
- **Android:** sending and saving files, QR invites, and the new message and host features. Still no Tor.
- **Windows:** double-click installers, one of which sets up Tor for you.
- **Tor:** bridges and pluggable transports, for networks that block it.
- **Radio:** region presets, shorter messages on the air, and reconnecting after an unplug.

### Downloads

- New builds for Linux on arm64 and Macs with Intel processors.
- `SHA256SUMS` lists every file's checksum. `gh attestation verify <file> --repo fstrx/commx` checks that a file was built from this repository.
