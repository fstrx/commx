# commx

A chat room that stops existing. Chat, voice calls and files for a few friends,
end-to-end encrypted, straight between your computers. No servers, no accounts.
When the host leaves, every copy commx holds is wiped.

![Two terminals. Bob makes a room, Alice joins with his invite, they talk, and then Bob ends the room and it's gone on both sides.](docs/demo.gif)

<sub>Recorded over Tor, with the waiting cut short: starting Tor and joining take
about a minute.</sub>

**Nobody outside the project has reviewed it.** If your safety depends on it,
use Signal.

## Install

macOS and Linux:

```
curl -fsSL https://raw.githubusercontent.com/fstrx/commx/main/install.sh | sh
```

It puts two programs into `~/.local/bin`, without root, after checking their
SHA-256. [Read it first](install.sh), if you like. To hide your IP address you
also need Tor: `brew install tor`, or `sudo apt install tor`.

Windows: get `commx-windows-x86_64.zip` from the
[latest release](https://github.com/fstrx/commx/releases/latest), unzip it, and
double-click `install-with-tor.cmd`. Android: `commx-android.apk`, from the same
place. It has no Tor yet, so people in the room see your IP address.

## Use

```
commx --tor
/alias new bob --ephemeral
/room new lounge
```

Send the invite it shows to a friend, over something you both trust. It works
once, for 10 minutes. They start commx the same way, and `/join` it. `/help` has
the rest, and the [manual](MANUAL.txt) has everything.

## Why not just use Signal, Briar or Session?

Mostly, you should. commx is for the other case: a few people who are all there
right now, and a conversation that shouldn't be anywhere afterwards.

| | commx | Signal | Briar | Session |
|---|---|---|---|---|
| To sign up | nothing | a phone number [^1] | nothing | nothing |
| Messages go through | the host's computer, a friend's | Signal's servers | Tor, Wi-Fi or Bluetooth, no servers | a network of volunteers' servers |
| A friend is offline | they miss it | they get it later | they get it later [^2] | they get it later, within 14 days |
| Afterwards | the room is wiped for everyone when it ends | stays on your devices, or disappearing messages | stays on your devices, or disappearing messages | stays on your devices, or disappearing messages |
| Hides your IP address from friends | with Tor, calls too | yes; for calls it's a setting | yes, over the internet | yes, except in calls [^3] |
| Voice calls | yes | yes, and video | no | beta, and video |
| Runs on | macOS, Linux, Windows, Android, and a browser to join | phones and computers | Android and computers | phones and computers |
| Reviewed by outsiders | **no** | yes, for years | yes, in [2017](https://cure53.de/pentest-report_briar.pdf) and [2023](https://opentech.fund/wp-content/uploads/2024/06/report_briar-android.pdf) | yes, in [2021](https://blog.quarkslab.com/audit-of-session-secure-messaging-application.html) |

So use **Signal** for everyday messages, and whenever it really matters.
**Briar** works without any internet. **Session** needs no phone number and has
an iPhone app.

And commx's own price: everyone has to be online at the same time, the room is
over if the host closes their laptop, and there's nothing for the iPhone except
joining from the browser. No program can stop a friend from taking a screenshot.

<sub>As of January 2027. Something wrong here? Please open an issue.</sub>

[^1]: A way without one is being tested on Android, for about $3.
[^2]: Once you're both online, or through a Briar Mailbox on a spare phone.
[^3]: The other person and a server of Session's see it then.

## More

- [What commx protects you from, and what it doesn't](docs/what-commx-protects.txt),
  without jargon
- [Manual](MANUAL.txt), with building from source
- [Security notes](SECURITY.md) and how to report a hole
- [Protocol](SPEC.md), [how the code is laid out](ARCHITECTURE.txt),
  [what changed](CHANGELOG.txt)
- [cxn](crates/cxn-cli/README.md): the same idea for any program. Your friend's
  website, game or ssh, over a private network that ends when you do.

AGPL-3.0-or-later.
