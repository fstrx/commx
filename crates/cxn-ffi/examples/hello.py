"""The same as hello.c, from Python, with nothing to install but the library.

    CXN_LIB=target/release/libcxn_ffi.so python3 hello.py host
    CXN_LIB=target/release/libcxn_ffi.so python3 hello.py join <invite>
"""

import os
import socket
import sys
import threading
from ctypes import CDLL, POINTER, byref, c_char_p, c_int, c_size_t, c_ssize_t
from ctypes import Structure, c_char, c_ubyte, c_uint16, c_uint32, c_void_p, string_at


class Key(Structure):
    _fields_ = [("bytes", c_ubyte * 32)]


class Member(Structure):
    _fields_ = [("name", c_char * 132), ("host", c_char * 132), ("key", Key), ("flags", c_uint32)]


cxn = CDLL(os.environ["CXN_LIB"])
# What isn't an int. Without this, ctypes cuts pointers in half.
cxn.cxn_last_error.restype = c_char_p
cxn.cxn_invite.restype = c_void_p
cxn.cxn_invite.argtypes = [c_void_p, c_uint32, c_uint32]
cxn.cxn_string_free.argtypes = [c_void_p]
cxn.cxn_start.argtypes = [c_void_p, POINTER(c_void_p)]
cxn.cxn_create.argtypes = [c_void_p, c_char_p, c_char_p, c_uint32, POINTER(c_void_p)]
cxn.cxn_join.argtypes = [c_void_p, c_char_p, c_char_p, c_char_p, POINTER(c_void_p)]
cxn.cxn_listen.argtypes = [c_void_p, c_uint16, POINTER(c_void_p)]
cxn.cxn_members.argtypes = [c_void_p, POINTER(Member), c_size_t]
cxn.cxn_connect.argtypes = [c_void_p, c_char_p, c_uint16]
cxn.cxn_connect.restype = c_ssize_t
cxn.cxn_accept.argtypes = [c_void_p, c_int, POINTER(Key)]
cxn.cxn_accept.restype = c_ssize_t
for free in (cxn.cxn_node_free, cxn.cxn_net_free, cxn.cxn_listener_free):
    free.argtypes = [c_void_p]
    free.restype = None


def check(result):
    if result < 0:
        raise OSError(f"{cxn.cxn_last_error().decode()} ({result})")
    return result


def handle(function, *args):
    out = c_void_p()
    check(function(*args, byref(out)))
    return out


def invite(net):
    text = cxn.cxn_invite(net, 0, 0)
    if not text:
        raise OSError(cxn.cxn_last_error().decode())
    try:
        return string_at(text)
    finally:
        cxn.cxn_string_free(text)


def answer(net, listener, wait):
    who = Key()
    with socket.socket(fileno=check(cxn.cxn_accept(listener, wait, byref(who)))) as s:
        members = (Member * 16)()
        n = min(check(cxn.cxn_members(net, members, 16)), 16)
        names = {bytes(m.key.bytes): m.name for m in members[:n]}
        s.sendall(b"hi " + names[bytes(who.bytes)])


def ask(net):
    with socket.socket(fileno=check(cxn.cxn_connect(net, b"bob", 7000))) as s:
        text = b"".join(iter(lambda: s.recv(4096), b""))
        print("bob says:", text.decode())


def main(what="", code=""):
    node = handle(cxn.cxn_start, None)
    if what == "join":
        net = handle(cxn.cxn_join, node, b"alice", code.encode(), None)
        ask(net)
    elif what in ("host", "demo"):
        net = handle(cxn.cxn_create, node, b"bob", b"lounge", 0)
        listener = handle(cxn.cxn_listen, net, 7000)
        if what == "host":
            print(invite(net).decode(), flush=True)
            answer(net, listener, -1)
        else:
            hers = handle(cxn.cxn_start, None)
            alice = handle(cxn.cxn_join, hers, b"alice", invite(net), None)
            asking = threading.Thread(target=ask, args=(alice,))
            asking.start()
            answer(net, listener, 10000)
            asking.join()
            cxn.cxn_net_free(alice)
            cxn.cxn_node_free(hers)
        cxn.cxn_listener_free(listener)
    else:
        sys.exit("hello.py host | join <invite>")
    cxn.cxn_net_free(net)
    cxn.cxn_node_free(node)


main(*sys.argv[1:])
