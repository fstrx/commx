/* cxn: small private networks between people who trust each other.
 *
 * Generated from crates/cxn-ffi/src/lib.rs. Don't edit it here.
 *
 * Rules for all of it:
 *
 * - Functions that can fail return CXN_OK or more, or one of the negative codes
 *   below. Those that return a pointer return NULL. cxn_last_error() has the
 *   words.
 * - Text is UTF-8 and ends with a zero.
 * - Time limits are in milliseconds: 0 doesn't wait, a negative one waits for as
 *   long as it takes.
 * - Everything may be used from several threads at once, except that nothing may
 *   be freed while another thread still uses it. To get a thread out of a call
 *   that waits, leave the network: the call then returns CXN_ENDED.
 * - The library has threads of its own, so a process that forks can use it on one
 *   side only.
 *
 * Not stable yet: functions and structs may change with every 0.x version. Build
 * against the header that came with the library.
 *
 * License: AGPL-3.0-or-later. A program that links this has to be under a
 * compatible license.
 */

#ifndef CXN_H
#define CXN_H

#include <stddef.h>
#include <stdint.h>

#define CXN_OK 0

/* Anything without a code of its own; see cxn_last_error(). */
#define CXN_FAILED (-1)

/* A pointer was NULL, text wasn't UTF-8, or a number has no meaning. */
#define CXN_BAD_ARGUMENT (-2)

/* Nothing came in time, or nobody answered. */
#define CXN_TIMED_OUT (-3)

/* The network is over, for us at least. */
#define CXN_ENDED (-4)

/* The member can't be reached right now. */
#define CXN_UNREACHABLE (-5)

/* Nothing listens there, or it isn't for us. */
#define CXN_REFUSED (-6)

/* Too many connections, or datagrams at once. */
#define CXN_TOO_MANY (-7)

/* A datagram holds at most CXN_MAX_DATAGRAM bytes. */
#define CXN_TOO_BIG (-8)

/* The host, or whoever we talk to, runs a version that can't do this. */
#define CXN_UNSUPPORTED (-9)

/* The other end closed it before it was open. */
#define CXN_CLOSED (-10)

/* Somebody broke the rules, perhaps the host. Tell your user. */
#define CXN_TAMPERED (-11)

/* The host told the two of you different things about who is in the network. It
 * may be lying. Tell your user. */
#define CXN_LISTS_DIFFER (-12)

/* A bug in cxn. */
#define CXN_BUG (-13)

/* The most that one datagram holds, in bytes. */
#define CXN_MAX_DATAGRAM 1200

/* Room for a member's name, with the zero. */
#define CXN_NAME_SIZE 132

/* Room for a member's address, with the zero. */
#define CXN_HOST_SIZE 132

/* Room for what an event has to say, with the zero. */
#define CXN_TEXT_SIZE 256

/* For cxn_options: datagrams go over TCP, too. */
#define CXN_NO_UDP 1

/* For cxn_create: ask before letting anyone in. See CXN_EVENT_KNOCK. */
#define CXN_APPROVE 1

/* For cxn_create: the network ends when any member drops, not only the host. */
#define CXN_ANY_MEMBER_ENDS_IT 2

/* `name` came in. */
#define CXN_EVENT_JOINED 1

/* `name` is gone. */
#define CXN_EVENT_LEFT 2

/* The link to `name` broke. They may come back. */
#define CXN_EVENT_AWAY 3

#define CXN_EVENT_BACK 4

/* Our own link to the host broke, and we're trying to get back. */
#define CXN_EVENT_LOST 5

#define CXN_EVENT_RECONNECTED 6

/* `name` was told something else about who is in the network: the host may be
 * lying. Tell your user. */
#define CXN_EVENT_LISTS_DIFFER 7

/* `name` waits to be let in, and `text` is their fingerprint. See cxn_answer(). */
#define CXN_EVENT_KNOCK 8

/* The network is over, and `text` says why. The last event there is. */
#define CXN_EVENT_ENDED 9

/* For cxn_member. */
#define CXN_IS_HOST 1

/* For cxn_member: that's us. */
#define CXN_IS_ME 2

/* For cxn_member: what we send each other doesn't go through the host. */
#define CXN_IS_DIRECT 4

/* For cxn_member: others were told the same key for this name. */
#define CXN_IS_CONFIRMED 8

/* For cxn_member: that isn't over Tor, though this node uses Tor; see
 * cxn_show_ip(). */
#define CXN_IS_SHOWN 16

/* A port of a network for datagrams. */
typedef struct cxn_datagrams cxn_datagrams;

/* Takes in streams on a port of a network. */
typedef struct cxn_listener cxn_listener;

/* One network we're in. */
typedef struct cxn_net cxn_net;

/* This process's place in any number of networks. */
typedef struct cxn_node cxn_node;

/* How to start. Anything that's NULL or 0 is up to us. */
typedef struct {
    /* Where to take in members of networks we host, like "0.0.0.0:4790". By
     * default any free port. */
    const char *listen;
    /* The address to put in invites, if others reach us at another one. */
    const char *advertise;
    /* The `tor` program, to do everything over Tor. */
    const char *tor;
    /* Where Tor keeps its files. Needed with `tor`. */
    const char *tor_dir;
    /* Direct links get through more routers if this STUN server, like
     * "stun.example.com" or "192.0.2.1:3478", tells us where we're seen on the
     * internet. Whoever runs it learns our IP address and when we try, also
     * with `tor`. By default nobody is asked. */
    const char *stun;
    /* CXN_NO_UDP, or 0. */
    uint32_t flags;
} cxn_options;

/* Who someone is. Two are the same person if all bytes are. */
typedef struct {
    uint8_t bytes[32];
} cxn_key;

typedef struct {
    /* What the host says they're called. */
    char name[CXN_NAME_SIZE];
    /* What to type to reach them in other cxn programs: "bob.lounge", or an
     * address made from their key. */
    char host[CXN_HOST_SIZE];
    cxn_key key;
    /* CXN_IS_HOST and the others. */
    uint32_t flags;
} cxn_member;

typedef struct {
    /* CXN_EVENT_JOINED or one of the others. Ignore those you don't know. */
    int kind;
    char name[CXN_NAME_SIZE];
    char text[CXN_TEXT_SIZE];
} cxn_event;

/* An ordinary socket: an int on Unix and a SOCKET on Windows. Negative if it's
 * an error code instead. */
typedef ptrdiff_t cxn_socket;

#ifdef __cplusplus
extern "C" {
#endif

/* The version of the library, like "0.9.0". */
const char *cxn_version(void);

/* What went wrong with the last call on this thread that failed. Good until the
 * next one that fails. */
const char *cxn_last_error(void);

/* Free text that the library returned. NULL is fine. */
void cxn_string_free(char *text);

/* Start a node. `options` may be NULL. */
int cxn_start(const cxn_options *options, cxn_node **node);

/* End every network this node is in, and free it. Streams that are still open
 * are cut, so let the other end finish first. What came from this node has to be
 * freed as well, before or after. NULL is fine. */
void cxn_node_free(cxn_node *node);

/* Where others reach us, or how far Tor is. */
char *cxn_status(const cxn_node *node);

/* Ask the router to let people from the internet in, for the networks we host,
 * until the node is freed. Do it before cxn_create() and cxn_invite(): invites
 * made from then on have the address, so whoever sees one learns it. Takes a
 * few seconds.
 *
 * CXN_OK if it's open, and CXN_UNREACHABLE if not; asking again later may help.
 * `said` gets a sentence for the user either way. It may be NULL; free it with
 * cxn_string_free(). */
int cxn_open_port(const cxn_node *node, char **said);

/* Host a new network called `name`, as `me`. It ends when we leave. */
int cxn_create(const cxn_node *node,
               const char *me,
               const char *name,
               uint32_t flags,
               cxn_net **net);

/* Join a network with an invite, as `me`. `password` is NULL unless the invite
 * needs one. If the host wants to approve of us first, this waits for that. */
int cxn_join(const cxn_node *node,
             const char *me,
             const char *invite,
             const char *password,
             cxn_net **net);

/* Leave. If we host it, it ends for everyone. The handle still has to be freed. */
int cxn_leave(const cxn_net *net);

/* Free the handle. That doesn't leave the network: cxn_leave() does. NULL is
 * fine. */
void cxn_net_free(cxn_net *net);

/* Host: make an invite for `uses` people that is good for `seconds`. 0 is one
 * person, and ten minutes. Free it with cxn_string_free(). */
char *cxn_invite(const cxn_net *net, uint32_t seconds, uint32_t uses);

/* Host: let someone in who waits (CXN_EVENT_KNOCK), or with 0 turn them away. */
int cxn_answer(const cxn_net *net, const char *name, int let_in);

/* Host: take someone out. Unless `ban` is 0, their key can't come back. They
 * can with a new key and a new invite. */
int cxn_remove(const cxn_net *net, const cxn_key *who, int ban);

/* Who is in the network. Writes at most `room` of them to `members` and returns
 * how many there are, which may be more. With a `room` of 0 it only counts. */
int cxn_members(const cxn_net *net, cxn_member *members, size_t room);

/* A member's key, by name. */
int cxn_find(const cxn_net *net, const char *name, cxn_key *who);

/* The number to compare with a member, in person or on a call. If both see the
 * same, nobody sits between you. Free it with cxn_string_free(). */
char *cxn_safety_number(const cxn_net *net, const cxn_key *who);

/* Connect directly to members who allow it too, instead of through the host.
 * They then learn your IP address, and you theirs. Over Tor nobody does, and it's
 * on from the start. 0 turns it off, and cuts what's open on direct links. */
int cxn_allow_direct(const cxn_net *net, int yes);

/* Over Tor only: let members who allow the same learn your IP address, the host
 * included, and learn theirs. Then you can connect without Tor in between, even
 * if neither could be reached from outside. It takes a public IPv6 address on
 * both ends, or `stun`. 0 takes it back, and cuts what's open on such links. An
 * error on a node that doesn't use Tor: there cxn_allow_direct() is all it
 * takes. */
int cxn_show_ip(const cxn_net *net, int yes);

/* The next thing that happened since we came in. Returns CXN_TIMED_OUT if
 * nothing did in time, and CXN_ENDED after CXN_EVENT_ENDED. */
int cxn_next_event(const cxn_net *net, int timeout_ms, cxn_event *event);

/* A socket to give to poll() or select(): it's readable while cxn_next_event()
 * has something to say. Don't read from it or close it. It's gone with the
 * network's handle. */
cxn_socket cxn_events_socket(const cxn_net *net);

/* Open a stream to a port of the member called `name`. It's yours: read, write
 * and close it like any TCP socket. If it's cut, reading and writing fail with
 * ECONNRESET or EPIPE. An end without an error is one the other side meant.
 *
 * On Linux, writing to a stream that was cut raises SIGPIPE, as with any socket:
 * ignore that signal or use send() with MSG_NOSIGNAL. */
cxn_socket cxn_connect(const cxn_net *net, const char *name, uint16_t port);

/* The same, by key. */
cxn_socket cxn_connect_key(const cxn_net *net,
                           const cxn_key *who,
                           uint16_t port);

/* Take in streams on a port of the network, from every member. It has nothing to
 * do with the ports of this machine. */
int cxn_listen(const cxn_net *net, uint16_t port, cxn_listener **listener);

/* The next stream that comes in, as from cxn_connect(). `who` is the key of the
 * member who opened it, which is proven; it may be NULL. Returns CXN_TIMED_OUT if
 * none came in time. */
cxn_socket cxn_accept(const cxn_listener *listener,
                      int timeout_ms,
                      cxn_key *who);

/* A socket to give to poll() or select(): it's readable while a stream waits, or
 * when none will come any more. Don't read from it or close it. It's gone with
 * the listener. */
cxn_socket cxn_listener_socket(const cxn_listener *listener);

/* Stop taking in streams. Those that were accepted stay open. NULL is fine. */
void cxn_listener_free(cxn_listener *listener);

/* Send and take in datagrams on a port of the network, for what is better lost
 * than late. Port 0 is any free one. What we send is worth having for `life_ms`:
 * 50, 100, 250 or 1000. After that, whoever still holds it throws it out. */
int cxn_datagrams_open(const cxn_net *net,
                       uint16_t port,
                       int life_ms,
                       cxn_datagrams **datagrams);

/* The port that others see them come from, and send to. */
int cxn_datagrams_port(const cxn_datagrams *datagrams);

/* Send one. The first to a member waits until there's a way to them, which can
 * take seconds; later ones don't wait. CXN_OK doesn't mean that it arrived. */
int cxn_datagrams_send(const cxn_datagrams *datagrams,
                       const cxn_key *to,
                       uint16_t port,
                       const uint8_t *bytes,
                       size_t size);

/* Take the next one. Returns its size, which can be 0, and writes at most `room`
 * bytes of it to `bytes`: with CXN_MAX_DATAGRAM nothing is ever cut off. `from`
 * and `port` say where it came from, and where an answer goes; they may be NULL.
 * Returns CXN_TIMED_OUT if none came in time. */
int cxn_datagrams_recv(const cxn_datagrams *datagrams,
                       int timeout_ms,
                       uint8_t *bytes,
                       size_t room,
                       cxn_key *from,
                       uint16_t *port);

/* A socket to give to poll() or select(): it's readable while there's a datagram
 * to take, or when none will come any more. Don't read from it or close it. It's
 * gone with the handle. */
cxn_socket cxn_datagrams_socket(const cxn_datagrams *datagrams);

/* Free the port. NULL is fine. */
void cxn_datagrams_free(cxn_datagrams *datagrams);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* CXN_H */
