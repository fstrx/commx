#!/usr/bin/env python3
"""Can two machines reach each other without an open port? And if not, why?

    python3 knock_probe.py      on both, at about the same time

Each prints a code. Paste it into the other one. It takes up to five minutes,
or two with --udp, --whisper or --ipv4, which try less.

Both go by the clock, so it has to be right to within a second on both. If it
isn't and you know by how much: --clock SECONDS is added to this machine's.

    --ipv4 HOST   over IPv4 and UDP. A machine can't know its own IPv4 address
                  outside, so this asks a STUN server, which then knows it too:
                  --ipv4 stun.cloudflare.com
Needs Python 3.8 and nothing else, not even cxn.

The code has this machine's IPv6 address in it, so send it privately. What's
printed at the end has no addresses in it.
"""

import argparse
import base64
import errno
import ipaddress
import json
import os
import platform
import random
import select
import socket
import struct
import subprocess
import sys
import threading
import time

ROUNDS = 4
clock_off = 0.0


def now():
    return time.time() + clock_off


def in_step():
    """Does the system know that its clock is right? None if it doesn't say."""
    try:
        out = subprocess.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
        return {b"yes": True, b"no": False}.get(out.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        return None


report = {}
errors = {}


def our_ip():
    """The address cxn would use. Sends nothing."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        s.connect(("2001:db8::1", 9))
        ip = s.getsockname()[0]
    except OSError as e:
        sys.exit(f"No IPv6 here at all ({errno.errorcode.get(e.errno, e.errno)}): "
                 "that's why. Please report this line.")
    if not ipaddress.ip_address(ip).is_global:
        sys.exit("This machine has IPv6, but no public address: that's why. "
                 "Please report this line.")
    return ip


class Outside:
    """An IPv4 UDP socket, and where others see it."""

    def __init__(self, server):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))
        self.server = socket.getaddrinfo(server, 3478, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
        self.at = self.ask()
        self.stop = threading.Event()
        threading.Thread(target=self.keep, daemon=True).start()

    def send(self):
        self.sock.sendto(struct.pack(">HHI", 1, 0, 0x2112A442) + os.urandom(12), self.server)

    def ask(self):
        self.sock.settimeout(1)
        for _ in range(5):
            self.send()
            try:
                data, who = self.sock.recvfrom(1000)
            except socket.timeout:
                continue
            i = 20
            while who == self.server and i + 4 <= len(data):
                kind, size = struct.unpack(">HH", data[i:i + 4])
                if kind == 0x20 and data[i + 5] == 1:
                    port, ip = struct.unpack(">HI", data[i + 6:i + 12])
                    return (socket.inet_ntoa(struct.pack(">I", ip ^ 0x2112A442)), port ^ 0x2112)
                i += 4 + size + -size % 4
        sys.exit("The STUN server doesn't answer. Please report this line.")

    def keep(self):
        """Routers forget."""
        while not self.stop.wait(10):
            self.send()


def udp(ip, port=0):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.bind((ip, port))
    return s


def tcp(ip, port=0):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    if platform.system() != "Windows":
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port))
    return s


def worked(what):
    report[what] = True


def shake(s, token):
    """It counts if both hear each other."""
    try:
        s.settimeout(3)
        s.sendall(token)
        got = b""
        while len(got) < len(token):
            more = s.recv(len(token) - len(got))
            if not more:
                return False
            got += more
        return got == token
    except OSError:
        return False
    finally:
        s.close()


def trouble(what, e):
    name = "no answer" if isinstance(e, socket.timeout) else errno.errorcode.get(e.errno, str(e))
    if name == "ETIMEDOUT":
        name = "no answer"
    seen = errors.setdefault(what, {})
    seen[name] = seen.get(name, 0) + 1


def heard_within(sock, secs):
    """Anything there after `secs`? Always takes that long: two that answer each
    other at once would flood the line."""
    time.sleep(secs)
    return select.select([sock], [], [], 0)[0]


def beat(sock, to, hear, until, what):
    """Send now and then, and see whether anything comes in at `hear`."""
    while now() < until:
        try:
            sock.sendto(b"probe", to)
        except OSError as e:
            trouble(what, e)
        if heard_within(hear, 0.2):
            try:
                data, who = hear.recvfrom(100)
                if data == b"probe" and who[0] == to[0]:
                    worked(what)
            except OSError as e:
                trouble(what, e)


def seen(sock, to, until):
    """Like `beat`, but also answers to wherever the other one's packets really
    come from: something on the way may change their port."""
    froms = set()
    while now() < until:
        for data, where in [(b"named", to)] + [(b"seen", f) for f in froms]:
            try:
                sock.sendto(data, where)
            except OSError as e:
                trouble("UDP, sending", e)
        if heard_within(sock, 0.2):
            try:
                data, who = sock.recvfrom(100)
            except OSError:
                continue
            if who[0] != to[0] or data not in (b"named", b"seen"):
                continue
            froms.add(who[:2])
            worked("UDP, to the port we named" if data == b"named"
                   else "UDP, to the port they saw")
            worked("their port is the one they named" if who[1] == to[1]
                   else "their port was CHANGED on the way")
            if len(froms) > 8:
                froms.clear()


# Some firewalls shut a way for good if the first packet comes from outside. So
# one end whispers: its packets open its own router, but get only a few hops
# far. The other end's are then the first that anyone sees.
HOPS = (3, 4, 5)


def hops(s, n):
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, n)


def whisper_udp(sock, to, until, whisper, what):
    n, heard, normal = 0, False, sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS)
    while now() < until:
        n += 1
        try:
            hops(sock, HOPS[n % len(HOPS)] if whisper and not heard else normal)
            sock.sendto(b"both" if heard else b"one", to)
        except OSError as e:
            trouble(what, e)
        if heard_within(sock, 0.2):
            try:
                data, who = sock.recvfrom(100)
            except OSError:
                continue
            if who[:2] == to and data in (b"one", b"both"):
                heard = True
                if data == b"both":
                    worked(what)


def whisper_tcp(ip, port, to, until, whisper, what):
    n = 0
    while now() < until and what not in report:
        n += 1
        s = tcp(ip, port)
        try:
            if whisper:
                hops(s, HOPS[n % len(HOPS)])
            s.settimeout(0.15 if whisper else 1.5)
            s.connect(to)
            if shake(s, b"probe"):
                return worked(what)
        except OSError as e:
            if not whisper:
                trouble(what, e)
        finally:
            s.close()
        if not whisper:
            time.sleep(0.05)
            continue
        s = tcp(ip, port)
        try:
            s.listen(4)
            s.settimeout(1)
            peer, who = s.accept()
            if who[:2] == to and shake(peer, b"probe"):
                return worked(what)
        except OSError:
            pass
        finally:
            s.close()


def whispers(start, ip, them, mine, ours, ports, first):
    for turn in (0, 1):
        we = (turn == 0) == first
        who = "we whisper" if we else "they whisper"
        time.sleep(max(0, start + 28 * turn - now()))
        u, t = ("u-open", "t-both") if turn == 0 else ("u-both", "t-long")
        whisper_udp(mine[u], (them, ports[u]), start + 28 * turn + 10, we, "UDP, " + who)
        if mine[t].fileno() != -1:
            mine[t].close()
        time.sleep(max(0, start + 28 * turn + 12 - now()))
        whisper_tcp(ip, ours[t], (them, ports[t]), start + 28 * turn + 26, we, "TCP, " + who)


def call(ip, to, until, what):
    while now() < until and what + ", out" not in report:
        s = tcp(ip)
        s.settimeout(3)
        try:
            s.connect(to)
            if shake(s, b"probe"):
                worked(what + ", out")
        except OSError as e:
            trouble(what, e)
        s.close()
        time.sleep(0.3)


def answer(listener, them, until, what):
    listener.settimeout(0.3)
    while now() < until:
        try:
            s, who = listener.accept()
        except OSError:
            continue
        if who[0] == them and shake(s, b"probe"):
            worked(what + ", in")


def knock(ip, port, to, until, what, patience):
    """What cxn does: connect, and listen for a moment, from the same port."""
    while now() < until and what not in report:
        s = None
        try:
            s = tcp(ip, port)
            s.settimeout(min(patience, max(0.1, until - now())))
            s.connect(to)
            if shake(s, b"probe"):
                return worked(what)
        except OSError as e:
            trouble(what, e)
        finally:
            if s:
                s.close()
        try:
            s = tcp(ip, port)
            s.listen(4)
            s.settimeout(random.uniform(0.02, 0.08))
            peer, who = s.accept()
            if who[:2] == to and shake(peer, b"probe"):
                return worked(what)
        except OSError:
            pass
        finally:
            s.close()


def one_round(start, ip, mine, them, ports):
    at = lambda name: (them, ports[name])
    wait = lambda t: time.sleep(max(0, start + t - now()))
    wait(0)
    beat(mine["u-both"], at("u-open"), mine["u-open"], start + 6, "UDP, uninvited")
    beat(mine["u-both"], at("u-both"), mine["u-both"], start + 14, "UDP, both at once")
    listen = threading.Thread(target=answer, daemon=True,
                              args=(mine["t-open"], them, start + 23, "TCP, uninvited"))
    listen.start()
    wait(15)
    call(ip, at("t-open"), start + 21, "TCP, uninvited")
    listen.join()
    for name, begin, end, patience, what in (
        ("t-both", 24, 38, 0.7, "TCP, both at once"),
        ("t-long", 40, 54, 13, "TCP, both at once, patiently"),
    ):
        port = mine[name]
        if not isinstance(port, int):
            port = mine[name].getsockname()[1]
            mine[name].close()
            mine[name] = port
        wait(begin)
        knock(ip, port, at(name), start + end, what, patience)


def main():
    global clock_off
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--udp", action="store_true")
    p.add_argument("--whisper", action="store_true")
    p.add_argument("--ipv4", metavar="HOST")
    p.add_argument("--clock", type=float, metavar="SECONDS")
    args = p.parse_args()
    whisper, less = args.whisper, args.udp or args.whisper or args.ipv4
    if args.clock is not None:
        clock_off = args.clock
    elif in_step() is False:
        sys.exit("This machine's clock isn't synchronized, and the probe goes by it. "
                 "`sudo timedatectl set-ntp true` turns that on.")
    outside = Outside(args.ipv4) if args.ipv4 else None
    ip = outside.at[0] if outside else our_ip()
    mine = {"u-both": outside.sock} if outside else {n: (udp if n[0] == "u" else tcp)(ip)
            for n in ("u-open", "u-both", "t-open", "t-both", "t-long")}
    if not outside:
        mine["t-open"].listen(8)
    ours = {n: s.getsockname()[1] for n, s in mine.items()}
    if outside:
        ours["u-both"] = outside.at[1]
    print("\nPaste this into the other one:\n")
    print(base64.b64encode(json.dumps([ip, ours, now()]).encode()).decode() + "\n")
    while True:
        try:
            them, ports, their_time = json.loads(base64.b64decode(input("Its code: ").strip()))
            break
        except ValueError:
            print("That's not one. Once more.")
    if their_time > now() + 2:
        sys.exit(f"The two clocks are at least {their_time - now():.0f} s apart, "
                 "so this would tell nothing.")
    net = lambda a: ipaddress.ip_network(a + ("/32" if outside else "/64"), strict=False)
    same = net(ip) == net(them)
    if ports == ours:
        sys.exit("That's this machine's own code.")
    # Both go by the clock, so nobody has to press anything at the same time.
    start = (int(now() + 3) // 60 + 1) * 60
    rounds = 2 if less else ROUNDS
    for n in range(rounds):
        at = time.strftime("%H:%M", time.localtime(start + 60 * n - clock_off))
        print(f"round {n + 1} of {rounds}, at {at}, takes a minute ...", flush=True)
        if whisper:
            first = (ip, ours["u-open"]) < (them, ports["u-open"])
            whispers(start + 60 * n, ip, them, mine, ours, ports, first)
            continue
        if less:
            time.sleep(max(0, start + 60 * n - now()))
            if outside:
                outside.stop.set()
            seen(mine["u-both"], (them, ports["u-both"]), start + 60 * n + 30)
            continue
        one_round(start + 60 * n, ip, mine, them, ports)
    print(f"\nPlease report from here on:\n\n{platform.system()} {platform.release()}, "
          f"{'the SAME network as the other one' if same else 'different networks'}")
    if whisper:
        for what in ("UDP, we whisper", "UDP, they whisper",
                     "TCP, we whisper", "TCP, they whisper"):
            why = "" if what in report else errors.get(what, "")
            print(f"{'yes' if what in report else 'NO ':<5}{what:<20}{why}")
        return
    if less:
        for what in ("UDP, to the port we named", "UDP, to the port they saw",
                     "their port is the one they named", "their port was CHANGED on the way"):
            print(f"{'yes' if what in report else 'NO ':<5}{what}")
        return print(errors or "")
    for what in ("UDP, uninvited", "UDP, both at once", "TCP, uninvited, in",
                 "TCP, uninvited, out", "TCP, both at once", "TCP, both at once, patiently"):
        why = errors.get(what.replace(", in", "").replace(", out", "")
                         if what.startswith("TCP, uninvited") else what, {})
        why = "" if what in report else ", ".join(f"{k} x{v}" for k, v in why.items())
        print(f"{'yes' if what in report else 'NO ':<5}{what:<32}{why}")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nstopped")
