# Changelog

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
