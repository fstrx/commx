# cxn (commxnet)

**Status:** draft 1, a proposal. It says what cxn should be, so the design can
be argued with before there is code. Parts marked **[exists]** work in commx
today; everything else is new, and nothing here can be used on its own yet.
Steps 1 and 2 of §12 are done: the crate `cxn` holds the network under a room,
and streams between members work in it. commx doesn't switch them on yet.

cxn is a userspace network layer: small private internets that you join by
invite, that run over whatever connection there is, and that vanish when they
end. Any program can use one. commx, the chat app, is the first.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.
"SPEC" means [SPEC.md](SPEC.md), the commx room protocol, version 4.

## 1. What it should feel like

Bob shares the website he's building:

```
bob$   cxn new lounge --as bob
       cx1:...
bob$   cxn expose 8080 --as web
       web is open to everyone in lounge

alice$ cxn join --as alice
       Invite: cx1:...
alice$ cxn open bob.lounge:8080
       (a browser window opens with Bob's site)
```

No domain, no account, no company in the middle. Alice needs no open port. Bob
hosts, so Alice must be able to reach him: on the same LAN, through one
open port (§5.7), or with `--tor`, which needs neither. When Bob closes the
network, the address stops existing.

## 2. Goals and non-goals

Goals:

1. **Your address is your key.** Nobody hands out addresses or can take one.
2. **Invite-only.** You can't scan, find or join a network without an invite.
3. **It ends.** A network lives as long as the people it depends on.
4. **End to end.** The host passes traffic on, but can't read it.
5. **Any carrier.** TCP and Tor first. The layer above can't tell which.
6. **No admin rights.** No kernel driver, no virtual network card, no
   certificate to install.

Non-goals:

- **Anonymity of its own.** Hiding among users takes a lot of users. A small
  network hides nobody, and saying otherwise would get people hurt. Run cxn
  over Tor for that (§10).
- **Reaching the normal internet.** No exit nodes. They bring abuse and legal
  trouble, and they aren't needed for the goals.
- **Wiping other programs.** cxn forgets its own keys and traffic. A browser
  keeps its cache and history; cxn can't change that and MUST NOT claim to.
- **Staying up when everyone has left.** See goal 3.

## 3. Layers

```
 apps        commx chat │ websites, git, games ...
 local API   cxn open, cxn map, SOCKS5, Rust library              §8, §9
 streams     reliable, in order, with flow control                §6
 datagrams   fast, may be lost, have an expiry                    §6.1
 tunnels     member to member, encrypted past the host            §5
 network     members, invites, keys, kill switch                  [exists] SPEC §6, §9-12
 link        Noise XX + ML-KEM-768, padding                       [exists] SPEC §7
 carrier     TCP, UDP, Tor                                        [exists]
```

A cxn **network** is a commx room (SPEC §2) whose members can also open
tunnels to each other. Joining, approval, removal, key changes and the kill
switch are the ones in SPEC, unchanged. A chat room and a network aren't two
things: every network can carry chat, and a room gains tunnels when both ends
support them.

**Negotiation.** Bit 0 of `Caps.features` (SPEC §8) means "speaks cxn tunnels",
bit 1 "and datagrams", and bit 2 "and can knock" (§5.6). The messages in §5 and
§6.1 MUST be sent only to a peer that set the bit. A commx v4 member without the
bit stays in the room and simply can't be reached. Members only hear
the host's bits that way, so the two ends of a tunnel tell each other theirs in
its `Hello` (§5.2).

## 4. Addresses and names

**Key address.** The one that can't be faked:

```
addr  = BLAKE3_derive_key("cxn address v0", sign_pk || dh_pk)     ; 32 bytes
label = base32_lower(addr), no padding                            ; 52 characters
host  = label ".cxn"
```

It names a member, not a network. If you share several networks with them, any
of those may carry the connection.

All 32 bytes are used, unlike the 80-bit fingerprint people compare by eye:
nobody types this one, so there's no reason to shorten it.

**Name.** The one people use: `<alias>.<network>.cxn`.

- `<network>` is a label the *local user* picked when creating or joining. It
  defaults to the room's name and MUST be unique on that node. Two people may
  call the same network different things.
- `<alias>` is a member's name in that network.
- Both MUST match `[a-z0-9]([a-z0-9-]*[a-z0-9])?`, at most 63 characters, after
  lowercasing ASCII. commx aliases may contain more than that; a member whose
  alias doesn't fit, or whose lowercased alias equals another member's, has no
  name, only a key address.

**What a name is worth.** The member list comes from the host (SPEC, OPEN-3),
so a dishonest host could tell a new member that its own key is "bob". Members
therefore compare lists whenever they open a tunnel (§5.4). A client MUST show
which of these a name is:

| shown as | means |
|---|---|
| unconfirmed | only the host says so |
| confirmed by alice, mika | their lists have the same key for this name |
| verified | you compared safety numbers with this person |

"Confirmed" is weaker than "verified": a host can invite its own extra members
and have them confirm anything.

**DNS.** `.cxn` is not a real top-level domain, and nobody reserves it, so it
could become one. RFC 9476 sets `.alt` aside for names like these. Both work,
everywhere a name is accepted:

```
bob.lounge.cxn  =  bob.lounge.cxn.alt
```

Clients print the short form. If `.cxn` is ever delegated in the real DNS, the
next release prints the long one, and drops the short one a release later. A
resolver MUST NOT pass either form to DNS, since that would tell strangers who
someone talks to. Everything in §8 resolves names itself.

## 5. Tunnels

A tunnel is an encrypted channel between two members, carried by the host or,
if both want that, by a connection of their own (§5.5).

### 5.1 Messages

New `WireMsg` variants, appended to SPEC §8:

| # | variant | direction | fields |
|---|---|---|---|
| 21 | `TunnelOpen` | both | `room_id`, `tunnel: [16]`, `peer: [32]`, `data` |
| 22 | `TunnelData` | both | `room_id`, `tunnel: [16]`, `peer: [32]`, `data` |
| 23 | `TunnelCredit` | H→M | `room_id`, `tunnel: [16]`, `peer: [32]`, `bytes: u32` |
| 24 | `TunnelClose` | both | `room_id`, `tunnel: [16]`, `peer: [32]`, `reason: u8` |
| 25 | `DirectHello` | M→M | `ticket: [16]` (§5.5) |
| 26 | `TunnelDgram` | both | `room_id`, `tunnel: [16]`, `peer: [32]`, `life: u8`, `data` (§6.1) |
| 27 | `SeenAt` | H→M | `ip: Ipv4Addr` (§5.6) |

- `peer` is a member's `sign_pk`: the destination on the way to the host, the
  sender on the way from it. The host MUST replace it with the key of the
  connection the message came in on, never trust it.
- `tunnel` is random, chosen by the opener. The two members and `tunnel`
  together identify a tunnel. An opening message for one that exists already
  MUST be ignored.
- `data` is at most 16288 bytes, which with what's around it fills a 16 KiB
  frame.
- These messages MUST only be sent to a node that announced feature bit 0
  (`TUNNELS`) in its `Caps` (SPEC §8). Others can't decode them, and drop the
  connection.
- The host MUST refuse a `peer` that isn't a member or didn't set the feature
  bit, with `TunnelClose { reason: 1 }`.
- The host MAY itself be one end of a tunnel. It uses the same messages.

Close reasons: 0 done, 1 unreachable, 2 refused, 3 too many, 4 protocol error,
5 too slow, 6 network ended.

### 5.2 Handshake

The tunnel is a second Noise channel inside the first. It's the handshake of
SPEC §7.1 (XX plus ML-KEM-768, a fresh static key each time), with

```
prologue = "cxn-tunnel-v0" || room_id || opener.sign_pk || target.sign_pk
```

and `"cxn tunnel secret v0"`, `"cxn tunnel i2r v0"` and `"cxn tunnel r2i v0"`
as the key derivation contexts, plus `"cxn dgram i2r v0"` and
`"cxn dgram r2i v0"` for §6.1. Message 1 travels in `TunnelOpen`, the rest in
`TunnelData`. Then each side proves its alias, the target first:

```
target → opener   sig_t = Sign_target(channel_binding(h, "cxn-target"))
opener → target   sig_o = Sign_opener(channel_binding(h, "cxn-opener"))
```

Each side MUST check the signature against the key it meant to reach (opener)
or that `peer` names and the member list contains (target), before any stream
is opened. A host that puts itself in the middle can't produce the signature.
The signature travels in the first record each side sends, together with what
§5.4 needs:

```
Hello { sig: Vec<u8>, greeting: Greeting, features: u64 }
```

`features` has the bits of §3 that this end set. An older end doesn't send it;
what's read there is padding, so 0.

The handshake MUST finish within 10 s (60 s over Tor). The keys ratchet
every 64 frames, as in SPEC §7.1. Records are padded so that the frame around
them lands on one of the sizes given there: `padded_len(n + 16 + 96) - 96`
bytes, tag included.

**Coming back.** When a link to the host breaks, or is silent for too long, the
member connects again (SPEC §12.4). It has 15 s for that, or 2 min over Tor,
unless the host chose otherwise. Then it's out, or if it was the host who went
quiet, the network is over.

**Signs of life.** Each end says something at least every 15 s, if only
`Alive` (§6), and closes the tunnel after hearing nothing for 60 s. That's how
a host is noticed that quietly stops carrying it.

**Broken links.** A tunnel ends when either member's connection to the host
does, also in a network that lets members come back (SPEC §12.4). What was on
its way is lost, so there's nothing to resume.

**Age.** After an hour, the opener SHOULD open a new tunnel, put new streams
on it, and close the old one once its last stream ends and no datagram has used
it for 10 s.

### 5.3 What the host may and may not do

The host MUST keep a tunnel's records in order and MUST NOT drop one
(datagrams excepted, §6.1): the
cipher counts frames, so a gap breaks the tunnel. If it can't deliver, it
closes the tunnel (reason 5).

To keep that from costing unlimited memory, the host lends credit. A tunnel
starts with 256 KiB in each direction. A sender MUST NOT have more than its
credit in flight, and the host returns credit with `TunnelCredit` as the bytes
leave on the other link. A record counts as at least 256 bytes. A sender that
exceeds its credit has its tunnel closed (reason 4).

A sender SHOULD keep some credit back for small records, so that a keystroke
doesn't wait behind a download in the same tunnel.

Tunnel traffic shares the lowest-priority lane with files (**[exists]** in
`commxd`), below heartbeats, chat and voice. The host MUST serve tunnels in
turn, so one download can't starve the others.

### 5.4 Comparing what the host said

Each side's `Hello` (§5.2) says where it stands:

```
Greeting { next_seq: u64, head: [32], members: [32] }
members  = BLAKE3_derive_key("cxn member list v0",
             postcard(list of (sign_pk, dh_pk, name), sorted by sign_pk))
```

with the values of SPEC §10.1 at that moment. Nodes keep `members` for their
last 1024 blocks, next to the heads they keep already. Whoever is ahead checks
the other's greeting against its own record at `next_seq`; whoever is behind
waits up to 10 s for the missing blocks. A member that joined after `next_seq`
can't compare, and says so instead of guessing.

Then each side sends its verdict, and streams start once both have:

```
Verdict = Same (0) | CantTell (1) | Different (2)
```

- **Same**, from either side: the names of everyone who was a member at that
  point are now confirmed by this member (§4).
- **Different**, from either side, or still waiting for blocks after those
  10 s: one of three is lying: the host, the other member, or a
  modified client. Which one can't be proven, so a client MUST close the
  tunnel, open no streams, and tell the user plainly. It MUST NOT end the
  network by itself, or any member could end it by sending a false greeting.

SPEC §10.1 already catches a host that shows people different histories, but
only when someone writes a message. A network where nobody chats needs this.

For chat, the next protocol version SHOULD add the same `members` value to
every signed payload, beside `seen_head`. That breaks v4, so it waits until
there are other reasons to break it.

### 5.5 Direct links

Through the host, every byte costs the host twice and takes the long way round.
Two members who both want it connect to each other instead.

**Who learns what.** Without Tor, a direct link shows two members each other's
IP address. So a node MUST NOT ask for one, agree to one or say where it is
unless its user allowed that for this network. Over Tor each member gets an
onion address for the network, which shows nobody anything, so there it's on
from the start. An address is only ever said inside a tunnel: the host sees two
members talk, but not that.

**Agreeing.** The opener of a tunnel asks. The frames are part of §6:

```
Direct = Willing                                             (0)
       | Unwilling                                           (1)
       | Reach { addrs: Vec<String>,
                 onion_key: Option<[32]>, ticket: [16] }     (2)
```

1. The opener sends `Willing`. The target answers `Unwilling`, or `Reach`:
   where it is, and a random ticket.
2. The opener connects to those addresses (at most 4) and takes the first that
   really is the target. If none is, it sends a `Reach` of its own, and the
   target tries. If that fails too, the target says `Unwilling`.
3. If both ask at once, the question of the member with the lower key counts,
   and the other gets no answer.

After a failure, the opener asks again after 30 s, then 60 s, and so on up to
10 min. If both members are behind routers that let nothing in, §5.6 may help.

**Connecting.** The connection starts as any other does (SPEC §7.1), which
proves nothing yet about who's there. The first message is
`DirectHello { ticket }`. Then follow the messages of one tunnel, opened by
whoever connected, with `room_id` and `peer` all zero: the handshake of §5.2
says who it is and in which network, and the lists are compared as in §5.4. The
`Tunnel*` messages mean the same as before, except that nobody lends credit,
since there's nobody in between.

- A ticket is good once, for the member it was given to, and not for long. A
  wrong one gets the same answer as a wrong invite.
- A member picks the addresses we connect to, so a node MUST NOT connect to
  names, to itself, or to link-local, multicast or broadcast addresses, and
  over Tor only to onion addresses. It MUST NOT agree more often than every
  15 s (unless the last attempt worked), and MUST take equally long over every
  failure. Otherwise a member could use it to look around its network.

**Using it.** New streams take the direct link once it's up. A first stream
waits up to 1.5 s for one that's being made (not over Tor, where it takes
longer), since a stream stays on the link it was opened on. If the link breaks,
its streams fail, and new ones go through the host until there's another.

**When it ends.** With the network, with either one's membership, and when
either user no longer allows it. If a member's connection to the host breaks,
the direct link stays for as long as that member may come back. In that time
the member doesn't hear of anyone's removal, so a direct link to someone who
was removed can last that long at that end.

### 5.6 Knocking

A router at home lets nothing in, except what looks like an answer. So if two
members connect to each other at the same moment, each router takes the other's
attempt for one. Bit 2 (`KNOCKS`) of `features` says that an end can do this.
Where both have set it, whoever says `Reach` first says where it will knock
from, and the other answers with the same before it starts:

```
Knock { answer: bool, at: Vec<SocketAddr>, udp: Option<u16>,
        quic: Option<Quic> }
```

- `at` has at most one IPv6 and one IPv4 address, each with a port picked for
  this attempt alone. It MUST NOT be the port the node listens on: a system
  that lets two sockets share a port may let others take it away.
- An IPv6 address is the node's own, since nothing translates it. For IPv4 the
  port is a guess: most routers at home keep its number.
- **Nobody else is asked**, unless the user picks a server (§5.9). A node learns
  its IPv4 address outside from the host, which sees it anyway: `SeenAt { ip }`,
  sent to members with `KNOCKS` that come from a public address. A host that
  lies here only makes the attempt fail, or sends a few packets to the wrong
  place.
- Both connect from their port to the other's, again and again for 5 s. In
  between they listen on it for a moment, only for that one address: without a
  router in the way, two attempts could otherwise keep missing each other.
- The connection is then like any other direct link, opened by the one who got
  the ticket. Whoever gave it MUST NOT take anything else there.
- To an end that didn't set the bit, `Knock` is a protocol error.
- `udp` is the port of the node's UDP socket. Both send pings there until they
  hear each other, which opens the way in the same manner.
- `quic` is for doing the same over UDP (§5.9). Both are tried at once, and what
  works first is taken.
- A node MUST NOT knock at an address that isn't public, and the limits of §5.5
  hold here too: once for each time it agreed, and after 5 connections that came
  to nothing it stops.

It doesn't work if a router picks new port numbers, as those of providers that
share one IPv4 address among customers often do, unless both have IPv6. Then
everything goes through the host as before.

### 5.7 An open port for the host

At home, a router usually stands between the host and the internet, and lets
nothing in. `cxn new --open-port` asks it to: with PCP (RFC 6887), NAT-PMP (RFC
6886) or UPnP, whichever it speaks. Code: `crates/cxn/src/router/`.

- It's off unless asked for. It changes something on a device that isn't ours
  alone, and it puts the host's address into invites, so whoever sees an invite
  learns where the host is.
- Only the router is asked, never a server on the internet. So we can tell what
  the router says, but not whether anyone really gets through.
- The port is asked for an hour at a time, renewed every ten minutes, and closed
  when the node stops. If the node dies, it closes by itself within the hour,
  except on routers that only know ports that stay open for good.
- A port that already leads to somebody else MUST be left alone. TCP and UDP
  have to get the same number, since an invite names only one.
- Answers from the local network can't be trusted. Only the default router's
  own count, and no URL in them may lead anywhere but to that router.
- The host's IPv6 address, if it has a public one, goes into invites as well,
  and with UPnP the router is asked to let others in there.

An invite then has up to three addresses: the router's, the IPv6 one, and the
one at home, because many routers don't lead back in from the inside (SPEC §6).

It can't help behind a provider that puts many customers behind one IPv4 address
(CGNAT). The router's own address gives that away, and the node says so. What's
left then is IPv6 or Tor.

### 5.8 Reaching the host by knocking

A host whom nobody can reach, and whose router opens no port, can still be
reached over Tor. That's slow, so Tor is only used to meet: with `--show-ip`,
the host and a member knock (§5.6), and what they send each other takes the
direct link that comes of it. Nobody else is needed, and nothing is asked of a
server unless the user picks one (§5.9).

- It's off unless asked for, on both ends, for each network. It gives away what
  Tor is there to hide: each of the two learns the other's IP address, and that
  it belongs to this onion service. Members who don't allow it keep going over
  Tor, and learn nobody's address.
- In a network over Tor, an end MUST NOT set `KNOCKS` in its `Hello` unless its
  user allowed this. So neither end ever says where it is to one that doesn't
  want to be found. After a change, new streams get new tunnels.
- Between the host and a member, `Reach` has no addresses: they're connected
  over Tor already. A `ticket` from there is good for the knock alone. The host
  MUST refuse it at its onion service.
- Between two other members, knocking comes first, and an onion service (§5.5)
  if nothing came of it within 15 s.
- Only IPv6, since over Tor nobody can tell a node its IPv4 address (§5.6),
  except for a STUN server (§5.9).
- Joining, the member list, credit and signs of life stay on the link over Tor.
  If that one ends, the direct link has no more rights than any other (§5.5).

### 5.9 Knocking over UDP

Mobile networks often let nothing in over TCP, not even what looks like an
answer, but are less strict with UDP. So the ends knock that way too, each from
a port of its own, and run QUIC over what comes of it, for a stream that works
like one over TCP. Code: `crates/cxn/src/transport/quic.rs`.

```
Quic { at: Vec<SocketAddr>, card: { cert: [32], word: [15] } }
```

- A knock is a byte, 1 for "here" or 2 for "here, and I've heard you", and the
  `word` of whoever it's for: 16 bytes that QUIC can't mistake for its own. Both
  send one every 100 ms.
- **The port may be another one than `at` says.** So an end also answers to
  where the other's knocks come from, at most four places, and the same rule
  holds for them: only public addresses. What isn't 16 bytes with the right word
  gets no answer at all.
- The one with the ticket starts QUIC once it has heard that it was heard, and
  opens the one stream there is. In it comes what would come over TCP: our
  handshake, `DirectHello`, one tunnel. **QUIC's own encryption isn't relied
  on.** Both ends still show a certificate, made for this attempt alone, and
  `cert` is its BLAKE3 hash, so that strangers can't get in the way.
- Datagrams (§6.1) go beside the stream, each one as `life` and the sealed
  bytes, as long as they fit into one packet. Otherwise they take the stream.
- `no_udp` turns it off.

**IPv4 needs somebody outside**, since over Tor no one knows a node's address,
and some routers don't keep the number of the port. With `cxn start --stun
SERVER`, the node asks that STUN server (RFC 8489), from the port it's about to
knock from.

- It's off unless asked for, and no server is built in. Whoever runs one learns
  the node's IP address and when it tries to meet someone, though not whom, or
  what for. Anyone can run one.
- It MUST only be asked right before knocking, so only if the user allows direct
  links, and over Tor only with `--show-ip`. The question and the lookup of the
  server's name don't go over Tor.
- It has 1.5 s to answer, and a second for its name. Without an answer the node
  does what it can without.
- A server that lies makes the attempt fail, or sends a few packets to the wrong
  place, as with `SeenAt`.

It doesn't work if both routers pick a new port for every address they talk to,
or if one does and the other goes by the port. Then it's the host, or Tor.

## 6. Streams

Inside a tunnel, each Noise message holds one of:

```
Frame = Open   { stream: u32, port: u16 }        (0)
      | Accept { stream: u32 }                   (1)
      | Data   { stream: u32, bytes: Vec<u8> }   (2)
      | Credit { stream: u32, bytes: u32 }       (3)
      | Fin    { stream: u32 }                   (4)   no more data from this side
      | Reset  { stream: u32, code: u8 }         (5)   both directions, now
      | Alive                                    (6)   nothing to say
      | Direct { .. }                            (7)   §5.5, never on a direct link
      | Knock  { .. }                            (8)   §5.6, the same
```

encoded with postcard, as in SPEC §4.

- The opener of the tunnel uses odd stream numbers, the target even ones. Each
  new stream's number MUST be higher than the last.
- `Data` before `Accept` is a protocol error and closes the tunnel.
- Each direction of a stream starts with 64 KiB of credit. The *receiver*
  returns credit as the application reads, so a slow reader slows its own
  stream and no other. Exceeding it closes the tunnel. The receiver MAY give
  more once the application reads; this implementation goes up to 1 MiB, for 16
  streams at a time.
- A stream is over when both sides sent `Fin`, or one sent `Reset`. What
  arrived before a `Fin` can still be read after a `Reset`.
- If a stream ends any other way, the application MUST get an error, never
  something that looks like the end of the data.

Reset codes: 0 cancelled, 1 refused, 2 local service unreachable, 3 too many.

**Refused means refused.** A port that isn't exposed, and one that is but not
to you, MUST get the same answer after the same steps. Otherwise members could
map what others are running.

The host sees that two members have a tunnel, how much it carries and when. On
a direct link it sees only that they first had one through it. It sees neither ports nor the number of streams nor content.

### 6.1 Datagrams

Games and calls need the newest data, not all of it. A stream delivers
everything in order, so one lost packet holds up the rest. A datagram is sent
once, may be lost or overtaken, and carries **how long it's worth having**.

That last part is what's different from plain UDP. A player's position is
useless after 100 ms, but a relay normally can't know that, so under load it
delivers old positions late and makes everything later. Here every queue can
throw out what has expired, and the host can do it **without being able to
read any of it**.

```
data   = BE64(ctr) || XChaCha20-Poly1305(K[n], nonce, plain, aad)
plain  = postcard({ port: u16, src: u16, bytes }) || zeros up to a size class
n      = ctr / 512 (rounded down)
nonce  = 16 zero bytes || BE64(ctr)
K[n+1] = BLAKE3_derive_key("cxn dgram ratchet v0", K[n])
aad    = room_id || tunnel || life
```

- The keys belong to the tunnel (§5.2), and the other way has its own: K[0] is
  `BLAKE3_derive_key("cxn dgram i2r v0", secret)` for what the opener sends,
  `"cxn dgram r2i v0"` for the target, from the tunnel's `channel_secret`. The
  `room_id` in `aad` is the network's on a direct link, too.
- Either end sends datagrams only once the tunnel is ready for streams, and only
  if both said in their `Hello` that they know them.
- `life` is a class: 0 = 50 ms, 1 = 100 ms, 2 = 250 ms, 3 = 1 s. The program
  picks one per port; 100 ms is the default. The sender and the host each drop
  a datagram that has waited in their queues longer than that. Clocks aren't
  synchronised, so only waiting counts, not travel time. Waiting for the first
  tunnel to a member doesn't count: whatever a game sends first may be late, but
  should arrive.
- When a queue is full, the oldest goes first, not the newest.
- `ctr` never repeats. After 30 s on one key the sender skips ahead to the next
  multiple of 512, so keys ratchet with time as well. Old keys are erased; the
  receiver keeps the current and previous one, and follows a sender forward
  under the same limits as SPEC §13.4.
- The receiver keeps a replay window of 1024 and drops what's outside it, or
  under a key it no longer has.
- `bytes` is at most 1200, since QUIC doesn't work with less and many games send
  that much. Size classes of `plain` are 128, 256, 512, 1024 and 1208. Anything
  bigger is refused with an error the program sees, not split. Up to 1016 bytes
  always fit a path with an MTU of 1280, the least IPv6 allows. The biggest class
  makes packets of up to 1394 bytes, which a VPN in between may be too narrow for.
- `src` stands for the sender's local port, so that a game server can tell two
  players behind one member apart. An answer goes to that port, and streams and
  datagrams have ports of their own.

**Path.** Direct mode uses the UDP path that calls already have (SPEC §13.4),
with a new `UdpMsg` variant 3 holding `tunnel`, `peer`, `life` and `data`. Where
UDP is blocked, and always over Tor, datagrams travel as

```
TunnelDgram { room_id, tunnel, peer, life: u8, data }              (26)
```

on the connection itself, after calls and before everything else. That works,
but it's late whenever TCP is late: over Tor, expect a turn-based game, not a
shooter.

A direct link (§5.5) has a UDP path of its own, made from its `channel_secret` in
the same way. Whoever dialled sends the pings, to the address that worked for
TCP. `room_id` and `peer` are zero there, as in all its messages. With several
tunnels to a member, a datagram takes one with UDP if there is one, and a direct
one before one through the host. Nothing is lost by changing: only streams have
to stay where they began.

**What the host checks.** It passes on a datagram only between two members who
have a tunnel through it, whose links both have bit 1, with a `life` it knows and
a length that one of the size classes gives. It writes the sender's key into
`peer` itself. If the host's link lacks bit 1, no datagrams are sent in that
network, not even over direct links, and `--udp` says so.

**No flooding.** Datagrams have no flow control. Each member may send
256 KiB/s, enforced by sender and host, and by the receiver on a direct link. A
program that can use less SHOULD adapt by itself, as RFC 8085 asks of anything
over UDP.

An observer sees sizes in four classes, and timing. Unlike a call, a game
doesn't send at a constant rate, so when someone plays is visible.

## 7. Services

**Nothing is reachable by default.** A service exists after

```
cxn expose <local port> [--as <name>] [--port <n>] [--to <alias>]... [--in <network>]
           [--udp [--life <ms>]]
```

- The target is `127.0.0.1:<local port>`. Pointing it at another machine MUST
  need a separate, explicit flag, since it opens part of the user's LAN.
- `--to` limits it to certain members, by key rather than by name.
- It applies to one network and ends with it. It MUST NOT be saved to disk.
- With `--udp` it takes datagrams. Each remote sender gets its own local
  socket, closed after 60 s of silence, so the program can tell them apart. One
  member gets at most 64 of them.
- The client SHOULD say plainly what is being shared and with whom, and warn
  about well-known sensitive ports (SSH, databases, the Docker API).

**Who is calling.** To the local program every connection comes from
127.0.0.1, and many programs trust that. The program MUST be able to ask the
control socket which member is behind a connection, by its source port.

**Finding services.** Port 0 of every member answers with the services *the
asking member* may use, and is the only port open by default:

```
Services { list: Vec<{ port: u16, udp: bool, name: String }> }     ; at most 64
```

Names come from other people: receivers MUST clean them (SPEC §5).

## 8. Getting programs in

Three ways, all on loopback only:

| for | command | what it does |
|---|---|---|
| websites | `cxn open bob.lounge:8080` | opens a browser that sees only cxn (§8.1) |
| one program, one service | `cxn map bob.lounge:27015 [--udp]` | makes it `127.0.0.1:27015` (§8.2) |
| programs with proxy settings | `curl --proxy socks5h://127.0.0.1:4780 ...` | SOCKS5 (§8.3) |

### 8.1 Websites, with HTTPS features but no certificate

Browsers switch features off on `http://` pages (service workers, clipboard,
camera, WebCrypto), and a normal certificate for a `.cxn` name can't exist.
Installing a certificate authority of our own would fix that and be able to
fake every website, so cxn MUST NOT.

It isn't needed. Browsers trust `http://` on names ending in `.localhost`,
because that traffic never leaves the machine. So `cxn open` starts a browser
that sends everything to a small proxy in the node, which puts requests for such
names into the tunnel, where they're encrypted:

```
bob.lounge port 80      http://bob--lounge.localhost/
bob.lounge port 8080    http://bob--lounge.localhost:8080/
```

It's an honest use of that rule: browser to proxy stays on the machine, and
from there it's encrypted to Bob's node.

**Names.** `<alias>--<network>` is one label on purpose. Browsers let sites
under a common parent share cookies, and `bob.lounge` and `alice.lounge` have
one: Alice's page could plant cookies in Bob's. A network's local name MUST NOT
contain `--`; the split is at the last one. A member without a name (§4) has the
label of their key address instead.

**The locked browser.** Bob's page now counts as local, and local pages may
talk to other things on Alice's machine: her own development servers, a
database's admin page. Browsers ask before a page from the internet does that,
but not before one from `localhost`. So `cxn open` MUST start a browser

- with a temporary profile, deleted afterwards with its cache and history,
- that sends **everything**, `localhost` included, through the proxy, which
  refuses all but members' names,
- with WebRTC and QUIC unable to go around that proxy.

The page then reaches cxn sites and nothing else: not Alice's machine, not her
LAN, and not the internet, where it could have reported her IP address. Sites
that load fonts or scripts from elsewhere will break. Letting the internet in
(`--allow-internet`) isn't built yet; it MUST NOT lift the ban on the rest of
`localhost` or on the LAN, nor go around Tor.

If no browser can be started that way, `cxn open` MUST fail and say so. A
browser that ignores the settings shows nothing, since members' sites exist only
behind the proxy.

**The proxy.**

- It lets in only programs of the same user (§8.4), without exceptions.
- It MUST refuse requests that aren't written for a proxy. A page in Alice's
  ordinary browser can guess the port, but can only send the ordinary kind.
- One connection is for one request. Nothing the browser sends after it may
  reach that site, and the browser MUST be told to close: otherwise a site could
  read what's meant for another one, or answer for it.
- Heads that could be read in more than one way (stray line ends, folded lines,
  two lengths) MUST be refused.
- `CONNECT` leads to the same names, for WebSockets.
- The site's name SHOULD NOT be on the browser's command line, where other users
  of the machine see it. The browser starts at `http://cxn.localhost/`, which
  leads there.

Until 2026-12-27 this section had a gateway on a fixed port, with a one-time
code and a cookie to keep other pages out. With a browser that uses a proxy
anyway, both are unnecessary.

### 8.2 Any other program

`cxn map` opens a local port that leads to one service of one member. It works
for anything that lets you type an address: a game, an SSH client, a database
tool. It ends with the network, or with Ctrl-C.

With `--udp` it's a UDP port. Each local program that sends there gets a datagram
port of its own, which only the member and port it asked for can answer. With
`--life` it's `expose` for the way there: how long what *we* send is worth
having.

### 8.3 SOCKS5

A SOCKS5 proxy (RFC 1928) on `127.0.0.1:4780`, while the user wants it.

- It MUST accept only cxn names. IP addresses and other names are refused:
  this isn't a way out, and a mistake in a program's settings should fail
  loudly rather than leak.
- It supports `CONNECT` only. For datagrams there's `cxn map`.
- Port 80 of a name maps to port 80 of the member; there's no guessing.
- The documentation MUST send people to `cxn open` for browsers, because of the
  cookies and the local servers in §8.1.

### 8.4 Who may use these ports

Unlike the control socket, a loopback port is open to every user of the
machine. **Privacy wins over compatibility here**, but most programs won't
notice, because the check needs nothing from them:

1. When a connection comes in, the node asks the operating system who owns the
   other end: `/proc/net/tcp` and `/proc/net/udp` on Linux, the user's own
   process list on macOS, the TCP and UDP tables on Windows. The same user is
   let in. A socket whose program is gone has no owner, whatever the table says.
   UDP has no connections, so there it's about the port a datagram came from. If
   several sockets could have sent it, all of them have to be the user's, and
   since a port may change hands, the node asks again every 5 s. (On macOS it only
   sees the user's own. The system doesn't let two users have one port unless both
   ask to share it, as programs do for multicast.)
2. Otherwise a SOCKS5 user name and password (RFC 1929) is accepted; `cxn env`
   prints one, fresh for each run.
3. Anyone else is refused. If the owner can't be determined, that's a refusal
   too.

`--any-local-user` turns this off, and MUST NOT be the default.

Programs running as the same user can use all of it. That matches the control
socket.

## 9. Library

The crate is `cxn`. The aim is that a small program needs only this much:

```rust
let node = Node::builder().start().await?;
let net = node.join(Identity::generate("alice"), "cx1:...").await?;

// call someone
let mut s = net.connect("bob", 8080).await?;      // AsyncRead + AsyncWrite

// be called
let mut l = net.listen(7000)?;
while let Some(stream) = l.accept().await { /* stream.peer(): a verified key */ }

// the network is gone, and why
let reason = net.ended().await;
```

`expose`, `forward`, `socks` and `web` do what the commands of §7 and §8 do.
`net.allow_direct(true)` allows direct links (§5.5), as `cxn direct` does.
For datagrams (§6.1):

```rust
let game = net.datagrams(27015, Life::Ms100)?;     // or port 0, for any
while let Some(d) = game.recv().await {
    game.send_to(&d.from, d.port, b"pong").await?; // d.from: a verified key
}
```

`expose_udp` and `forward_udp` are for programs that know only UDP.

- `peer()` is always the key from §5.2, never something the peer merely said.
- When a network ends, every stream of it fails at once with that reason.
- Keys stay in locked memory (`secmem`, **[exists]**).
- The library MUST NOT write to disk unless asked to.

commx uses the same crate one level down, through `cxn::engine`: its messages
are part of the network's log, so it has to share a lock with it.

### 9.1 From C, and so from everything else

A separate crate, `cxn-ffi`, builds a C library and its header. It's what
Python, Go, Swift, C++ and game engines can call.

```c
cxn_node *node;
cxn_net *net;
cxn_start(NULL, &node);
int err = cxn_join(node, "alice", "cx1:...", NULL, &net);

cxn_socket fd = cxn_connect(net, "bob", 8080);  /* an ordinary socket */
send(fd, "hi", 2, 0);                  /* recv, poll and shutdown work too */

cxn_key who;
cxn_socket c = cxn_accept(listener, -1, &who);  /* who: a verified key */
```

- A stream is handed over as an ordinary local socket, so there are no
  callbacks and no runtime to learn, and it fits an existing `poll` loop. On
  Windows it's a `SOCKET`.
- That socket is one end of a TCP connection over loopback, on every system. A
  `socketpair` would do on Unix, but there a stream that was cut looks like one
  that ended, and a program MUST NOT take one for the other. Over TCP a cut is a
  reset (`ECONNRESET`). The library makes both ends itself and drops any
  connection that isn't from its own other end, so no other program gets in.
- Calls block, most with a time limit of the caller's choice. For `poll` loops,
  whatever can be waited for (streams coming in, datagrams, events) has a socket
  that is readable while something is there. It's only for waiting.
- Datagrams (§6.1) are sent and taken with calls of their own, each with the
  verified key of the member at the other end.
- Errors are codes, with `cxn_last_error()` for the words.
- A Rust panic MUST NOT cross into C; it becomes an error code. Nothing the
  other end does may raise a signal on the library's own threads.
- Everything else is an opaque pointer with one matching `_free`. Freeing the
  node ends all of its networks; the other handles stay valid, and say so.
- About 30 functions. What `cxn expose` and `cxn map` do isn't among them: a
  program that links the library doesn't need it. The header is generated from
  the code, and a test compares the two.
- It's tested by a C program, under AddressSanitizer, and from Python.

Linking it counts as linking `cxn`, so the license in §13 applies. A program
that can't accept that still has `cxn map`.

To keep this possible, the Rust API SHOULD stay with plain values and handles,
and not require callers to implement traits.

## 10. Security

| Who | Can | Can't |
|---|---|---|
| Someone on the network path | see that a node talks to the host, sizes (padded) and times | read anything, or tell cxn from commx |
| The host | see which members talk and, unless they have a direct link, how much, when, and how urgent their datagrams are; refuse to carry it; drop datagrams | read or change a tunnel, pose as a key you know, or lie about names to someone who then talks to an honest member |
| A member | reach what others exposed to them; attack those programs; with a direct link, learn your IP address (not over Tor, unless you use `--show-ip`), and be the one who sees when you talk | reach anything else, or learn that it exists |
| A removed member | keep what they already received | open or keep tunnels: they end with the membership |
| A member's website, in the locked browser | talk to its own server and other cxn sites | reach the viewer's machine, LAN or the internet |
| A website in your normal browser | try to send requests to the local ports | get an answer from the browser's proxy (§8.1) or SOCKS5; what you `cxn map` is an ordinary local port to it |
| Another user of the machine | see that cxn is running | use its ports (§8.4) |

- **Over Tor**, members and host don't learn each other's IP address. The
  programs you use may still give you away: a browser has a fingerprint, and
  a git commit has your name in it.
- **`--show-ip`** gives up what Tor hides, towards every member who uses it too.
  They learn that you, at your IP address, are in this network, and if you host
  it, that its onion service is yours. One who lies about their own address
  still learns yours. Someone who watches your line sees that you talk to them.
  Use it to get through routers, not to hide.
- **`--stun`** tells whoever runs that server your IP address, and when you try
  to meet someone. They can't tell who it is, but one who also watches the other
  end can guess it from the time. With Tor as well, they learn that you use
  something that isn't Tor.
- **Direct links over Tor** mean that every member who uses them runs an onion
  service for as long as the network lasts. Whoever got its address can tell
  whether it's still up, also after being removed, and an onion service is
  easier to track down than a client, for someone who can watch a lot of the
  Tor network. `cxn direct --off` avoids that.
- **Exposing a service means trusting everyone it's exposed to** with that
  program's bugs. cxn decides who can knock, not what happens inside.
- **When a network ends**, keys are wiped and streams cut. What the programs
  stored stays where they put it.
- **No outside review** has been done of cxn or commx.

## 11. Limits

| item | limit |
|---|---|
| tunnel record | 16288 bytes |
| tunnels per pair of members | 4 |
| tunnels per member | 64 |
| new tunnels per member | 5/s, burst 20 |
| streams per tunnel | 256 |
| new streams per tunnel | 50/s, burst 100 |
| credit, tunnel | 256 KiB per direction |
| credit, stream | 64 KiB per direction, up to 1 MiB once read from |
| datagram | 1200 bytes |
| datagrams per member | 256 KiB/s |
| datagrams waiting for a link that's busy | 512, the oldest goes first |
| tunnel without streams or datagrams | closed after 5 min |
| stream waiting for `Accept` | 10 s (60 s over Tor) |
| direct link, to connect | 5 s each way (120 s over Tor, 15 s for knocking) |
| knocks over UDP | 10/s, and as many to each of up to 4 places that answer |
| direct link over UDP, on its way at once | 4 MiB |

These are first guesses, except the credit. It caps speed at about 200 KiB
per round trip to the host. Measured on one machine, with the distance
simulated and both members equally far from the host:

| to the host and back | speed | a byte there and back, during a download |
|---|---|---|
| 0 ms | 53 MB/s | 6 ms |
| 20 ms | 7.8 MB/s | 49 ms |
| 50 ms | 3.6 MB/s | 110 ms |
| 150 ms | 1.2 MB/s | 311 ms |

More credit would be faster and cost the host more memory. Direct links (§5.5)
are the better answer. There, only the 1 MiB per stream counts, and the way is
half as long:

| to the other member and back | speed | a byte there and back, during a download |
|---|---|---|
| 0 ms | 291 MB/s | 2 ms |
| 20 ms | 35 MB/s | 25 ms |
| 50 ms | 17 MB/s | 54 ms |
| 150 ms | 6.3 MB/s | 156 ms |

Over UDP (§5.9) it's 121, 38, 16 and 4.7 MB/s, and 4.8 MB/s at 50 ms on a line
that loses 1%.

Datagrams, 64 a second from member to member through a host that's 50 ms away
and back from both, on lines that lose 1% and carry 2 MB/s. Simulated on one
machine, and TCP's way of dealing with loss is simplified:

| | arrived | half within | 99% within |
|---|---|---|---|
| UDP | 98% | 53 ms | 54 ms |
| UDP, during a download | 98% | 53 ms | 54 ms |
| TCP | 100% | 53 ms | 103 ms |
| TCP, during a download | 100% | 170 ms | 232 ms |

The last line is what a game gets where UDP is blocked: what the system has
already taken for sending can't be thrown out any more, however late it is.

## 12. Order of work

Each step is useful if the next one never happens.

1. **Split. Done.** Move links, joining, members, keys and the kill switch out
   of `commxd` into a `cxn` crate. commx behaves exactly as before, and its
   tests pass unchanged. The crate has no friendly API yet: a program on top handles
   the network's events itself, as commxd does (`crates/cxn/src/app.rs`). The
   API of §9 comes with step 3, built on that.
2. **Tunnels and streams. Done.** §5 and §6, with a hostile-host test: a host
   that reorders, drops, replays, swaps `peer`, sits in the middle or lies about
   the member list gets nothing but a closed tunnel and a warning
   (`crates/cxn/src/tunnel/tests.rs`). `engine::connect` and `Node::listen` open
   and take streams. They're off until a program calls `Node::allow_tunnels`,
   and commx doesn't, since it has no use for them before step 3.
3. **Getting programs in. Built** (§7, §8, §9), in `crates/cxn/src/local/` and
   `crates/cxn-cli`. Tested with the real program: the example in §1 between two
   nodes on one machine, also over the real Tor network, and a hostile website
   in Chrome and Firefox on macOS and Chrome on Linux, which got nowhere. CI
   checks that a second user is refused. Done when it has also run between two
   machines.
4. **Direct links. Built** (§5.5), in `crates/cxn/src/tunnel/direct.rs`. Tested
   with members who steal tickets, send us to addresses of their choice, or
   don't hang up when removed, and over the real Tor network. Done when it has
   also run between two machines in different places. Getting through two
   routers that let nothing in would be a step of its own.
5. **Datagrams. Built** (§6.1), in `crates/cxn/src/tunnel/dgram.rs`, and `--udp`
   (§7, §8.2) in `crates/cxn/src/local/udp.rs`. Tested with hosts that drop,
   repeat, alter and redirect them, members who flood, and programs that only
   know UDP. Done when a real game is playable over it on a LAN and across the
   internet.
6. **C library. Built** (§9.1), in `crates/cxn-ffi`. Tested by a C program that
   uses every function, also wrongly, and under AddressSanitizer, and from
   Python. Done when somebody has used it in a program of their own.
7. **Several hops.** Only if real networks outgrow one host. Routing among
   people who don't trust each other is a research problem, so not a promise.

**Radio** isn't planned for tunnels. A LoRa packet holds 134 bytes of text and
a node may send about 25 an hour (SPEC §18); the handshake alone is over 2 KB.
Chat keeps working there.

## 13. Decisions and open questions

Decided on 2026-12-27:

| id | question | decision |
|---|---|---|
| C1 | `.cxn` or `.cxn.alt` | Both (§4). |
| C2 | HTTPS | Not needed: names in `.localhost` get the same browser features without a certificate (§8.1). |
| C3 | Other users of the machine | Privacy first: refused by default, with a check most programs don't notice (§8.4). |
| C4 | The host as bottleneck | Direct links (§5.5). The host stays a single point of failure; see C8. |
| C5 | The host's word on names | Members compare lists in every new tunnel (§5.4). |
| C6 | Datagrams | Yes, with an expiry that a blind relay can act on (§6.1). At most 1200 bytes rather than 1024, so that QUIC works. |
| C7 | License | AGPL-3.0-or-later, like commx (below). |

**License.** cxn is for the people using it, so improvements to it stay theirs:
anyone who ships a changed cxn, or runs one for others over a network, has to
publish the changes. What that means in practice:

- Programs that *link* the `cxn` crate or its C library have to be under a compatible license.
- Programs that only *use* a network, through `cxn open`, `cxn map` or SOCKS5,
  aren't affected. Any program can run over cxn.
- The license covers this code, not the protocol. Anyone may write their own
  implementation from this document.

Still open:

| id | question |
|---|---|
| OPEN-C8 | **When the host leaves, the network ends.** Direct links don't change that: the host still does the joining, the ordering and the kill switch. For commx that's the point. A network might want `cxn handover bob`: the host signs its role over to a member who is present and agrees. Automatic takeover stays out, since "the host vanished" must keep meaning something. |
| OPEN-C9 | **Who lied?** When two member lists differ (§5.4), nothing proves whose is false. Signed greetings might. |
| OPEN-C10 | **Browsers.** The lock is tested in Chrome 159 and Firefox 160 on macOS (`crates/cxn-cli/tests/locked.rs`): HTTP, WebSockets, WebRTC and QUIC to this machine and its LAN address all stay inside. Other browsers built on Chrome should behave the same, untested. Safari can't be locked. Browsers installed as snaps can't read the profile, and so show nothing. |

## 14. Prior art

Worth reading before building: Reticulum (key addresses over any carrier,
including LoRa), Yggdrasil and cjdns (key addresses, many hops), iroh and
libp2p (libraries for direct links), Tor onion services (addresses as keys,
real anonymity), and Tailscale (what easy setup feels like). For datagrams: QUIC
datagrams (RFC 9221) and the delivery timeouts in the Media over QUIC drafts,
which also let relays drop what is too old. What cxn adds is the lifecycle:
invite-only networks that end, on purpose.
