/* Uses the library the way a C program would. Run by tests/c.rs. */
#include "cxn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#define poll WSAPoll
#define close_socket closesocket
typedef SOCKET sock;
typedef HANDLE thread;
#define THREAD(name) DWORD WINAPI name(LPVOID arg)
#define START(t, f, arg) (t = CreateThread(NULL, 0, f, arg, 0, NULL))
#define JOIN(t) WaitForSingleObject(t, INFINITE)
static void nap(int ms) { Sleep(ms); }
#else
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>
#define close_socket close
typedef int sock;
typedef pthread_t thread;
#define THREAD(name) void *name(void *arg)
#define START(t, f, arg) pthread_create(&t, NULL, f, arg)
#define JOIN(t) pthread_join(t, NULL)
static void nap(int ms) { usleep(ms * 1000); }
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define WAIT 15000
#define CHECK(x)                                                               \
    do {                                                                       \
        if (!(x)) {                                                            \
            fprintf(stderr, "line %d: %s\n(last error: %s)\n", __LINE__, #x,   \
                    cxn_last_error());                                         \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

static int readable(cxn_socket s, int ms) {
    struct pollfd p;
    memset(&p, 0, sizeof p);
    p.fd = (sock)s;
    p.events = POLLIN;
    return poll(&p, 1, ms) == 1;
}

static void send_all(cxn_socket s, const char *text) {
    int n = (int)strlen(text);
    CHECK(send((sock)s, text, n, MSG_NOSIGNAL) == n);
}

/* Until the end. Returns how much, or -1 if it was cut. */
static int recv_all(cxn_socket s, char *buf, int room) {
    int all = 0, n;
    while ((n = (int)recv((sock)s, buf + all, room - all, 0)) > 0) all += n;
    if (n < 0) return -1;
    return all;
}

/* Closes with a reset, as a program does that crashes with unread data. */
static void slam(cxn_socket s) {
    struct linger l;
    l.l_onoff = 1;
    l.l_linger = 0;
    setsockopt((sock)s, SOL_SOCKET, SO_LINGER, (const char *)&l, sizeof l);
    close_socket((sock)s);
}

static int free_port(void) {
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    sock s = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(s, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(getsockname(s, (struct sockaddr *)&a, &n) == 0);
    close_socket(s);
    return ntohs(a.sin_port);
}

static cxn_event event(cxn_net *net, int kind) {
    cxn_event e;
    do CHECK(cxn_next_event(net, WAIT, &e) == CXN_OK);
    while (e.kind != kind);
    return e;
}

static void nonsense(void) {
    cxn_node *node = (cxn_node *)1;
    cxn_options o;
    cxn_key k;
    CHECK(cxn_start(NULL, NULL) == CXN_BAD_ARGUMENT);
    CHECK(strstr(cxn_last_error(), "NULL"));
    memset(&o, 0, sizeof o);
    o.listen = "nowhere";
    CHECK(cxn_start(&o, &node) == CXN_FAILED && node == NULL);
    o.listen = "\xff\xfe";
    CHECK(cxn_start(&o, &node) == CXN_BAD_ARGUMENT);
    o.listen = NULL;
    o.flags = 0x80;
    CHECK(cxn_start(&o, &node) == CXN_BAD_ARGUMENT);
    o.flags = 0;
    o.tor = "tor";
    CHECK(cxn_start(&o, &node) == CXN_BAD_ARGUMENT);
    CHECK(cxn_status(NULL) == NULL);
    CHECK(cxn_invite(NULL, 0, 0) == NULL);
    CHECK(cxn_connect(NULL, "bob", 1) == CXN_BAD_ARGUMENT);
    CHECK(cxn_accept(NULL, 0, &k) == CXN_BAD_ARGUMENT);
    CHECK(cxn_events_socket(NULL) == CXN_BAD_ARGUMENT);
    CHECK(cxn_datagrams_port(NULL) == CXN_BAD_ARGUMENT);
    CHECK(cxn_members(NULL, NULL, 0) == CXN_BAD_ARGUMENT);
    cxn_node_free(NULL);
    cxn_net_free(NULL);
    cxn_listener_free(NULL);
    cxn_datagrams_free(NULL);
    cxn_string_free(NULL);
}

static void people(cxn_net *bob, cxn_net *alice) {
    cxn_member m[4];
    cxn_key b, a;
    char *x, *y;
    CHECK(cxn_members(bob, NULL, 0) == 2);
    memset(m, 0x55, sizeof m);
    CHECK(cxn_members(alice, m, 1) == 2);
    CHECK(m[1].flags == 0x55555555); /* no more than there's room for */
    CHECK(cxn_members(alice, m, 4) == 2);
    CHECK(!strcmp(m[0].name, "bob") && !strcmp(m[0].host, "bob.lounge"));
    CHECK(m[0].flags & CXN_IS_HOST && m[1].flags & CXN_IS_ME);
    CHECK(cxn_find(alice, "bob", &b) == CXN_OK && !memcmp(&b, &m[0].key, 32));
    CHECK(cxn_find(bob, "alice", &a) == CXN_OK && !memcmp(&a, &m[1].key, 32));
    CHECK(cxn_find(bob, "mallory", &a) == CXN_FAILED);
    CHECK(strstr(cxn_last_error(), "mallory"));
    CHECK(cxn_find(bob, "alice", &a) == CXN_OK);
    x = cxn_safety_number(alice, &b);
    y = cxn_safety_number(bob, &a);
    CHECK(x && y && !strcmp(x, y));
    cxn_string_free(x);
    cxn_string_free(y);
}

static void streams(cxn_net *bob, cxn_net *alice) {
    cxn_listener *l, *again;
    cxn_socket a, b;
    cxn_key who, want;
    char buf[100000];
    int i;

    CHECK(cxn_connect(alice, "bob", 7) == CXN_REFUSED);
    CHECK(cxn_connect(alice, "mallory", 7) == CXN_FAILED);
    CHECK(cxn_listen(bob, 7, &l) == CXN_OK);
    CHECK(cxn_listen(bob, 7, &again) == CXN_FAILED && again == NULL);
    CHECK(cxn_accept(l, 0, NULL) == CXN_TIMED_OUT);
    CHECK(cxn_accept(l, 50, NULL) == CXN_TIMED_OUT);
    CHECK(cxn_listener_socket(l) >= 0 && !readable(cxn_listener_socket(l), 50));

    /* There and back, and an ordinary end. */
    for (i = 0; i < 20; i++) {
        /* It opens only once it's accepted, so that takes a second thread, or
           what a poll loop does: see `opener`. */
        extern THREAD(opener);
        thread t;
        START(t, opener, alice);
        CHECK(readable(cxn_listener_socket(l), WAIT));
        b = cxn_accept(l, WAIT, &who);
        CHECK(b >= 0);
        CHECK(cxn_find(bob, "alice", &want) == CXN_OK);
        CHECK(!memcmp(&who, &want, 32));
        CHECK(!readable(cxn_listener_socket(l), 0));
        CHECK(recv_all(b, buf, sizeof buf) == 5 && !memcmp(buf, "hello", 5));
        send_all(b, "hello yourself");
        close_socket((sock)b);
        JOIN(t);
    }
    cxn_listener_free(l);
    /* The port is free at once. */
    for (i = 0; i < 20; i++) {
        CHECK(cxn_listen(bob, 7, &l) == CXN_OK);
        cxn_listener_free(l);
    }
    a = cxn_connect(alice, "bob", 7);
    CHECK(a == CXN_REFUSED);
}

THREAD(opener) {
    char buf[100];
    cxn_socket a = cxn_connect((cxn_net *)arg, "bob", 7);
    CHECK(a >= 0);
    send_all(a, "hello");
    shutdown((sock)a, 1);
    CHECK(recv_all(a, buf, sizeof buf) == 14);
    CHECK(!memcmp(buf, "hello yourself", 14));
    close_socket((sock)a);
    return 0;
}

struct open {
    cxn_net *net;
    cxn_socket s;
};

static THREAD(open_one) {
    struct open *o = (struct open *)arg;
    o->s = cxn_connect(o->net, "bob", 8);
    return 0;
}

static void both_ends(cxn_net *alice, cxn_listener *l, cxn_socket *a,
                      cxn_socket *b) {
    struct open o;
    thread t;
    o.net = alice;
    START(t, open_one, &o);
    *b = cxn_accept(l, WAIT, NULL);
    JOIN(t);
    *a = o.s;
    CHECK(*a >= 0 && *b >= 0);
}

static void cuts(cxn_net *bob, cxn_net *alice) {
    cxn_listener *l;
    cxn_socket a, b;
    static char big[1 << 16];
    char buf[100];
    int i;
    CHECK(cxn_listen(bob, 8, &l) == CXN_OK);

    /* A program that dies isn't one that's done. */
    both_ends(alice, l, &a, &b);
    send_all(b, "half a sen");
    slam(b);
    CHECK(recv_all(a, buf, sizeof buf) == -1);
    close_socket((sock)a);

    /* Whoever stops listening halfway may not take the process with them: on
       Unix, SIGPIPE would. */
    for (i = 0; i < 20; i++) {
        both_ends(alice, l, &a, &b);
        slam(b);
        while (send((sock)a, big, sizeof big, MSG_NOSIGNAL) > 0) {
        }
        close_socket((sock)a);
        both_ends(alice, l, &a, &b);
        CHECK(send((sock)b, big, sizeof big, MSG_NOSIGNAL) > 0);
        slam(a);
        while (send((sock)b, big, sizeof big, MSG_NOSIGNAL) > 0) {
        }
        close_socket((sock)b);
    }
    cxn_listener_free(l);
}

static void datagrams(cxn_net *bob, cxn_net *alice) {
    cxn_datagrams *at, *from, *none;
    cxn_key b, a, who;
    uint8_t big[CXN_MAX_DATAGRAM + 1], buf[CXN_MAX_DATAGRAM];
    uint16_t port = 0;
    int i;
    CHECK(cxn_datagrams_open(bob, 5, 99, &none) == CXN_BAD_ARGUMENT && !none);
    CHECK(cxn_datagrams_open(bob, 5, 1000, &at) == CXN_OK);
    CHECK(cxn_datagrams_open(bob, 5, 1000, &none) == CXN_FAILED);
    CHECK(cxn_datagrams_open(alice, 0, 1000, &from) == CXN_OK);
    CHECK(cxn_datagrams_port(at) == 5 && cxn_datagrams_port(from) > 0);
    CHECK(cxn_find(alice, "bob", &b) == CXN_OK);
    CHECK(cxn_find(bob, "alice", &a) == CXN_OK);
    memset(big, 'x', sizeof big);
    CHECK(cxn_datagrams_send(from, &b, 5, big, sizeof big) == CXN_TOO_BIG);
    CHECK(cxn_datagrams_send(from, &b, 5, NULL, 1) == CXN_BAD_ARGUMENT);
    CHECK(cxn_datagrams_recv(at, 0, buf, sizeof buf, NULL, NULL) ==
          CXN_TIMED_OUT);
    CHECK(!readable(cxn_datagrams_socket(at), 0));

    CHECK(cxn_datagrams_send(from, &b, 5, big, CXN_MAX_DATAGRAM) == CXN_OK);
    CHECK(readable(cxn_datagrams_socket(at), WAIT));
    CHECK(cxn_datagrams_recv(at, 0, buf, sizeof buf, &who, &port) ==
          CXN_MAX_DATAGRAM);
    CHECK(!memcmp(buf, big, sizeof buf) && !memcmp(&who, &a, 32));
    CHECK(port == cxn_datagrams_port(from));
    CHECK(!readable(cxn_datagrams_socket(at), 0));

    /* The answer, into too little room; and an empty one. */
    CHECK(cxn_datagrams_send(at, &who, port, (uint8_t *)"jump", 4) == CXN_OK);
    memset(buf, 0, sizeof buf);
    CHECK(cxn_datagrams_recv(from, WAIT, buf, 2, NULL, NULL) == 4);
    CHECK(!memcmp(buf, "ju\0", 3));
    CHECK(cxn_datagrams_send(at, &who, port, NULL, 0) == CXN_OK);
    CHECK(cxn_datagrams_recv(from, WAIT, NULL, 0, NULL, NULL) == 0);

    /* Taking what's there, as a game does once a frame, takes all of it. */
    for (i = 0; i < 50; i++)
        CHECK(cxn_datagrams_send(from, &b, 5, big, 10) == CXN_OK);
    nap(500);
    for (i = 0; cxn_datagrams_recv(at, 0, buf, sizeof buf, 0, 0) == 10; i++) {
    }
    CHECK(i > 40);
    cxn_datagrams_free(at);
    cxn_datagrams_free(from);
}

static THREAD(accept_forever) {
    CHECK(cxn_accept((cxn_listener *)arg, -1, NULL) == CXN_ENDED);
    CHECK(strlen(cxn_last_error()) > 0);
    return 0;
}

static void leaving(cxn_net *bob, cxn_net *alice, cxn_node *hers) {
    cxn_listener *l, *lonely;
    cxn_datagrams *d;
    cxn_socket a, b;
    cxn_event e;
    cxn_key k;
    char buf[100];
    thread t;
    CHECK(cxn_find(alice, "bob", &k) == CXN_OK);
    CHECK(cxn_listen(bob, 8, &l) == CXN_OK);
    CHECK(cxn_listen(alice, 9, &lonely) == CXN_OK);
    CHECK(cxn_datagrams_open(alice, 9, 100, &d) == CXN_OK);
    both_ends(alice, l, &a, &b);
    START(t, accept_forever, lonely);
    nap(100);

    CHECK(cxn_leave(bob) == CXN_OK);
    JOIN(t);
    /* A network that ends cuts its streams; that's not their end either. */
    CHECK(recv_all(a, buf, sizeof buf) == -1);
    CHECK(recv_all(b, buf, sizeof buf) == -1);
    close_socket((sock)a);
    close_socket((sock)b);
    CHECK(readable(cxn_events_socket(alice), WAIT));
    e = event(alice, CXN_EVENT_ENDED);
    CHECK(strlen(e.text) > 0);
    CHECK(cxn_next_event(alice, -1, &e) == CXN_ENDED);
    CHECK(readable(cxn_events_socket(alice), 0));
    CHECK(cxn_connect_key(alice, &k, 8) < 0);
    CHECK(cxn_datagrams_recv(d, -1, NULL, 0, NULL, NULL) == CXN_ENDED);
    CHECK(cxn_datagrams_send(d, &k, 1, NULL, 0) < 0);
    CHECK(cxn_invite(bob, 0, 0) == NULL);

    /* What's left of a node that's gone still answers. */
    cxn_node_free(hers);
    CHECK(cxn_accept(lonely, -1, NULL) == CXN_ENDED);
    CHECK(cxn_connect_key(alice, &k, 8) < 0);
    CHECK(cxn_members(alice, NULL, 0) == 0);
    cxn_datagrams_free(d);
    cxn_listener_free(lonely);
    cxn_listener_free(l);
}

struct knock {
    cxn_node *node;
    const char *invite;
    cxn_net *net;
    int got;
};

static THREAD(knock) {
    struct knock *k = (struct knock *)arg;
    k->got = cxn_join(k->node, "alice", k->invite, NULL, &k->net);
    return 0;
}

/* There's no router to ask for a node that only listens here. */
static void no_port(void) {
    cxn_node *node;
    cxn_options o;
    char *said = (char *)&o;
    memset(&o, 0, sizeof o);
    o.listen = "127.0.0.1:0";
    CHECK(cxn_start(&o, &node) == CXN_OK);
    CHECK(cxn_open_port(node, &said) == CXN_UNREACHABLE);
    CHECK(said && strstr(said, "only takes connections from this machine"));
    CHECK(!strcmp(said, cxn_last_error()));
    cxn_string_free(said);
    CHECK(cxn_open_port(node, NULL) == CXN_UNREACHABLE);
    said = (char *)&o;
    CHECK(cxn_open_port(NULL, &said) == CXN_BAD_ARGUMENT && said == NULL);
    cxn_node_free(node);
}

/* The host lets people in by hand, and takes them out. */
static void the_door(void) {
    cxn_node *his, *hers;
    cxn_net *bob;
    cxn_options o;
    cxn_event e;
    cxn_key who;
    struct knock k;
    char *invite;
    thread t;
    int yes;
    memset(&o, 0, sizeof o);
    o.listen = "127.0.0.1:0";
    o.flags = CXN_NO_UDP;
    o.stun = "not a server";
    CHECK(cxn_start(&o, &his) == CXN_FAILED && his == NULL);
    o.stun = "127.0.0.1:9";
    CHECK(cxn_start(&o, &his) == CXN_OK && cxn_start(&o, &hers) == CXN_OK);
    CHECK(cxn_create(his, "bob", "lounge", CXN_APPROVE, &bob) == CXN_OK);
    CHECK(cxn_answer(bob, "alice", 1) == CXN_FAILED); /* nobody's there */
    for (yes = 0; yes < 2; yes++) {
        invite = cxn_invite(bob, 0, 0);
        CHECK(invite != NULL);
        memset(&k, 0, sizeof k);
        k.node = hers;
        k.invite = invite;
        START(t, knock, &k);
        e = event(bob, CXN_EVENT_KNOCK);
        CHECK(!strcmp(e.name, "alice") && strlen(e.text) > 0);
        CHECK(cxn_members(bob, NULL, 0) == 1);
        CHECK(cxn_answer(bob, "alice", yes) == CXN_OK);
        JOIN(t);
        CHECK(yes ? k.got == CXN_OK : k.got < 0 && k.net == NULL);
        cxn_string_free(invite);
    }
    CHECK(cxn_find(bob, "alice", &who) == CXN_OK);
    CHECK(cxn_remove(k.net, &who, 0) < 0); /* only the host */
    CHECK(cxn_remove(bob, &who, 1) == CXN_OK);
    event(k.net, CXN_EVENT_ENDED);
    event(bob, CXN_EVENT_LEFT);
    CHECK(cxn_members(bob, NULL, 0) == 1);
    CHECK(cxn_remove(bob, &who, 1) == CXN_FAILED);
    cxn_net_free(k.net);
    cxn_net_free(bob);
    cxn_node_free(hers);
    cxn_node_free(his);
}

/* A node that goes takes its streams along, and its port. */
static void a_node_goes(void) {
    cxn_node *his, *hers;
    cxn_net *bob, *alice, *old[5];
    cxn_listener *l;
    cxn_socket a, b;
    cxn_options o;
    char *invite, at[64], buf[10];
    int i;
    memset(&o, 0, sizeof o);
    o.listen = "127.0.0.1:0";
    CHECK(cxn_start(&o, &his) == CXN_OK && cxn_start(&o, &hers) == CXN_OK);
    CHECK(cxn_create(his, "bob", "lounge", 0, &bob) == CXN_OK);
    invite = cxn_invite(bob, 60, 1);
    CHECK(invite && cxn_join(hers, "alice", invite, NULL, &alice) == CXN_OK);
    cxn_string_free(invite);
    CHECK(cxn_listen(bob, 8, &l) == CXN_OK);
    both_ends(alice, l, &a, &b);
    invite = cxn_status(his);
    CHECK(invite && strlen(invite) < sizeof at);
    cxn_string_free(invite);
    cxn_node_free(his);
    CHECK(recv_all(b, buf, sizeof buf) == -1);
    CHECK(recv_all(a, buf, sizeof buf) == -1);
    close_socket((sock)a);
    close_socket((sock)b);
    event(alice, CXN_EVENT_ENDED);
    cxn_listener_free(l);
    cxn_net_free(bob);
    cxn_net_free(alice);
    cxn_node_free(hers);

    /* Nobody left behind: the port of one is free for the next, whatever else
       hasn't been freed yet. */
    snprintf(at, sizeof at, "127.0.0.1:%d", free_port());
    o.listen = at;
    for (i = 0; i < 5; i++) {
        CHECK(cxn_start(&o, &his) == CXN_OK);
        CHECK(cxn_create(his, "bob", "lounge", 0, &bob) == CXN_OK);
        cxn_node_free(his);
        old[i] = bob;
    }
    for (i = 0; i < 5; i++) cxn_net_free(old[i]);
}

int main(void) {
    cxn_node *his, *hers;
    cxn_net *bob, *alice, *none;
    cxn_options o;
    cxn_event e;
    char *invite;
#ifdef _WIN32
    WSADATA wsa;
    CHECK(WSAStartup(0x0202, &wsa) == 0);
#endif
    printf("cxn %s\n", cxn_version());
    nonsense();
    memset(&o, 0, sizeof o);
    o.listen = "127.0.0.1:0";
    CHECK(cxn_start(&o, &his) == CXN_OK);
    CHECK(cxn_start(&o, &hers) == CXN_OK);
    CHECK(cxn_create(his, "not a name!", "x", 0, &none) == CXN_FAILED && !none);
    CHECK(cxn_create(his, "bob", "lounge", 0x80, &none) == CXN_BAD_ARGUMENT);
    CHECK(cxn_create(his, "bob", "lounge", 0, &bob) == CXN_OK);
    CHECK(cxn_next_event(bob, 0, &e) == CXN_TIMED_OUT);
    invite = cxn_invite(bob, 0, 0);
    CHECK(invite != NULL);
    CHECK(cxn_join(hers, "alice", "cx1:rubbish", NULL, &none) < 0 && !none);
    CHECK(cxn_join(hers, "alice", invite, NULL, &alice) == CXN_OK);
    cxn_string_free(invite);
    e = event(bob, CXN_EVENT_JOINED);
    CHECK(!strcmp(e.name, "alice"));
    CHECK(cxn_invite(alice, 0, 0) == NULL); /* only the host */

    people(bob, alice);
    puts("people");
    streams(bob, alice);
    puts("streams");
    cuts(bob, alice);
    puts("cuts");
    datagrams(bob, alice);
    puts("datagrams");
    /* Without Tor there's nothing to show that isn't known. */
    CHECK(cxn_show_ip(bob, 1) == CXN_FAILED);
    CHECK(cxn_allow_direct(bob, 1) == CXN_OK);
    CHECK(cxn_allow_direct(alice, 1) == CXN_OK);
    streams(bob, alice);
    puts("streams, with direct links");
    leaving(bob, alice, hers);
    puts("leaving");
    cxn_net_free(alice);
    cxn_net_free(bob);
    cxn_node_free(his);
    the_door();
    puts("the door");
    no_port();
    puts("no port");
    a_node_goes();
    puts("done");
    return 0;
}
