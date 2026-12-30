/* Two people, one stream.
 *
 *   hello host             prints an invite and waits for someone
 *   hello join <invite>    says who answered
 *   hello demo             both, in one process
 *
 * cc hello.c -I ../include -L ../../../target/release -lcxn_ffi -o hello
 */
#include "cxn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#define close closesocket
#else
#include <sys/socket.h>
#include <unistd.h>
#endif

static void die(const char *what) {
    fprintf(stderr, "%s: %s\n", what, cxn_last_error());
    exit(1);
}

static cxn_node *start(void) {
    cxn_node *node;
    if (cxn_start(NULL, &node) < 0) die("start");
    return node;
}

/* Say hi to one person. */
static void answer(cxn_net *net, cxn_listener *listener, int wait) {
    cxn_member all[16];
    cxn_key who;
    char text[200];
    int i, n;
    cxn_socket s = cxn_accept(listener, wait, &who);
    if (s < 0) die("accept");
    n = cxn_members(net, all, 16);
    for (i = 0; i < n && i < 16; i++) {
        if (memcmp(&who, &all[i].key, sizeof who)) continue;
        snprintf(text, sizeof text, "hi %s", all[i].name);
        send(s, text, (int)strlen(text), 0);
    }
    close(s);
}

static void ask(cxn_net *net) {
    char text[200];
    int n, all = 0;
    cxn_socket s = cxn_connect(net, "bob", 7000);
    if (s < 0) die("connect");
    while ((n = (int)recv(s, text + all, (int)sizeof text - 1 - all, 0)) > 0)
        all += n;
    if (n < 0) {
        fprintf(stderr, "cut off\n");
        exit(1);
    }
    text[all] = 0;
    printf("bob says: %s\n", text);
    close(s);
}

#ifdef _WIN32
#include <windows.h>
static DWORD WINAPI ask_there(LPVOID net) { ask((cxn_net *)net); return 0; }
#else
#include <pthread.h>
static void *ask_there(void *net) { ask((cxn_net *)net); return NULL; }
#endif

int main(int argc, char **argv) {
    const char *what = argc > 1 ? argv[1] : "";
    cxn_node *node = start(), *hers = NULL;
    cxn_net *net = NULL, *alice = NULL;
    cxn_listener *listener = NULL;
    char *invite = NULL;

    if (!strcmp(what, "join") && argc > 2) {
        if (cxn_join(node, "alice", argv[2], NULL, &net) < 0) die("join");
        ask(net);
    } else if (!strcmp(what, "host") || !strcmp(what, "demo")) {
        if (cxn_create(node, "bob", "lounge", 0, &net) < 0) die("create");
        if (cxn_listen(net, 7000, &listener) < 0) die("listen");
        if (!(invite = cxn_invite(net, 0, 0))) die("invite");
        if (!strcmp(what, "host")) {
            printf("%s\n", invite);
            fflush(stdout);
            answer(net, listener, -1);
        } else {
            hers = start();
            if (cxn_join(hers, "alice", invite, NULL, &alice) < 0) die("join");
#ifdef _WIN32
            HANDLE t = CreateThread(NULL, 0, ask_there, alice, 0, NULL);
            answer(net, listener, 10000);
            WaitForSingleObject(t, INFINITE);
#else
            pthread_t t;
            pthread_create(&t, NULL, ask_there, alice);
            answer(net, listener, 10000);
            pthread_join(t, NULL);
#endif
        }
    } else {
        fprintf(stderr, "hello host | join <invite> | demo\n");
    }
    cxn_string_free(invite);
    cxn_listener_free(listener);
    cxn_net_free(alice);
    cxn_net_free(net);
    cxn_node_free(hers);
    cxn_node_free(node);
    return 0;
}
