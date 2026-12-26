# What commx protects you from, and what it doesn't

commx is a chat room that exists only while the people in it are connected.
The messages are never stored on a disk or a server. When the room ends, every
copy commx holds is wiped.

No outside expert has reviewed it yet. If a mistake could cost someone their
freedom or safety, use something with a long public record, such as Signal.

## In one table

| Who                                    | What they can learn                                                                                              |
|----------------------------------------|------------------------------------------------------------------------------------------------------------------|
| Someone on your Wi-Fi, or your provider | That you use commx, when, and roughly how much. Not what you say. With Tor: that you use Tor.                    |
| Someone who gets your computer later   | Your saved aliases, if they guess the passphrase. No messages. Files you saved with `/save` are ordinary files.  |
| Someone who gets it while a room is open | What's on the screen, and everything the program can still show.                                               |
| A stranger with a stolen invite        | They can get in if they're first. You'll see them join. Remove them, or require approval.                        |
| The host of the room                   | Everything said in it, who said it and when. Not your IP address, if you all use Tor.                            |
| A friend in the room                   | Everything they were shown. No program can stop a screenshot.                                                    |

## Three situations

**Planning a surprise party.** Make a room, send each friend an invite, talk,
close it. Nothing is left on anyone's computer unless they saved it. commx is
more than enough.

**A journalist and a source.** Both run commx with `--tor`, so neither learns
the other's address, and the network can't see that they talk. The invite is
the weak point: hand it over in person, then compare the safety number
(`/verify`). Remember what commx can't do: hide that the source's computer
has it installed, protect a computer that's already infected, or stop either
person from keeping notes.

**A group at a protest, with no phone network.** With LoRa radios, the group
can keep texting. The words are encrypted, but a radio is a beacon: anyone
with the right equipment can find where you're transmitting from. If being
located is the danger, turn the radio off. This mode is experimental and has
not been tried on real radios.

## Habits that matter more than the encryption

1. Send the invite some way that others can't read, and compare the safety
   number once.
2. Keep rooms small. Each person is another screen and another computer.
3. Use Tor when who you talk to matters as much as what you say.
4. End the room when you're done: `/nuke`, or Ctrl-X twice.
5. Lock your computer. An open room on an unlocked screen isn't secret.
