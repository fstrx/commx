#!/usr/bin/env python3
"""Try cxn between two real machines, and write down how it went.

    bob$    python3 two_machines.py bob
    alice$  python3 two_machines.py alice

Bob hosts. Alice pastes his invite and does the measuring; Bob's side only has
to stay open. A third person, mika, also lives on Bob's machine: she's there to
see whether two members get a link that doesn't go through the host. That tells
Alice's and Bob's machines each other's IP address. It takes about five minutes. Needs `cxn` and Python 3.8, nothing
else.

    --tor         everything over Tor, on both machines. Slower, needs `tor`
    --show-ip     the same, but Tor is only used to meet, if both can (IPv6).
                  Tells Alice's and Bob's machines each other's IP address
    --cxn PATH    which cxn to use, if not the installed one
    --start "..." more for `cxn start`, e.g. --start "--advertise 192.168.1.5:4790"
    --no-break    don't ask for the network to be cut

It uses a node of its own, so networks you're in aren't touched. But stop your
own node first (`cxn stop`), since both want the same port.

Alice's results go to cxn-report.txt. There are no invites, names, keys or
addresses in it.
"""

import argparse
import hashlib
import http.client
import http.server
import os
import platform
import queue
import re
import shlex
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

BLOCK = 64 * 1024
report = []


def say(text=""):
    print(text, flush=True)


def note(what, result, ok=True):
    """One line of the report."""
    line = f"{'ok  ' if ok else 'FAIL'}  {what:<34}{result}"
    report.append(line)
    say(line)


class Cxn:
    def __init__(self, args, start=""):
        self.exe = shutil.which(args.cxn)
        if not self.exe:
            sys.exit("no cxn here: cargo install cxn-cli")
        # Short: a socket's path may not be long.
        self.dir = tempfile.mkdtemp(prefix="cxn2-", dir=None if os.name == "nt" else "/tmp")
        self.maps = []
        self.tor = args.tor
        self.show = ["--show-ip"] if args.show_ip else []
        try:
            self.ok("start", *(["--tor"] if args.tor else []), *shlex.split(start or args.start))
        except BaseException:
            self.close()
            raise

    def run(self, *args, timeout=300):
        env = dict(os.environ, CXN_DIR=self.dir)
        return subprocess.run([self.exe, *args], env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=timeout)

    def ok(self, *args, **more):
        r = self.run(*args, **more)
        if r.returncode:
            # Not the arguments: an invite may be one.
            raise RuntimeError(f"cxn {args[0]}: {scrub(r.stderr.strip())}")
        return r.stdout.strip()

    def map(self, target, *more):
        """`cxn map`, and the local port it leads from."""
        p = subprocess.Popen([self.exe, "map", target, *more], stdin=subprocess.DEVNULL,
                             env=dict(os.environ, CXN_DIR=self.dir),
                             stdout=subprocess.PIPE, universal_newlines=True)
        self.maps.append(p)
        return int(re.match(r"127\.0\.0\.1:(\d+) ", p.stdout.readline())[1])

    def close(self):
        for p in self.maps:
            p.kill()
            p.wait()
        try:
            self.run("stop", timeout=20)
        except subprocess.TimeoutExpired:
            say("the node didn't stop")
        shutil.rmtree(self.dir, ignore_errors=True)


def scrub(text):
    """Without what's nobody else's business."""
    text = re.sub(r"cx[12]:\w+", "<invite>", text)
    text = re.sub(r"\b\w{16,}\.onion", "<onion>", text)
    text = re.sub(r"\[[0-9a-fA-F:.]*:[0-9a-fA-F:.]*\]", "<ip>", text)
    return re.sub(r"\b\d+\.\d+\.\d+\.\d+\b", "<ip>", text)


# What Bob shares.


class Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def reply(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/hello":
            return self.reply(b"hi from bob")
        # /noise/<bytes>: something new each time, and then its hash.
        left = int(self.path.rsplit("/", 1)[1])
        self.send_response(200)
        self.send_header("Content-Length", str(left + 32))
        self.end_headers()
        h = hashlib.sha256()
        while left:
            block = os.urandom(min(left, BLOCK))
            h.update(block)
            self.wfile.write(block)
            left -= len(block)
        self.wfile.write(h.digest())

    def do_POST(self):
        left, h = int(self.headers["Content-Length"]), hashlib.sha256()
        while left:
            block = self.rfile.read(min(left, BLOCK))
            if not block:
                return
            h.update(block)
            left -= len(block)
        self.reply(h.digest())


def echo(sock):
    while True:
        try:
            data, who = sock.recvfrom(2000)
            sock.sendto(data, who)
        except ConnectionResetError:
            pass  # Windows: an earlier answer found nobody


def bob(cxn, mika):
    site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    game = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    game.bind(("127.0.0.1", 0))
    threading.Thread(target=echo, args=(game,), daemon=True).start()

    invite = cxn.ok("new", "lounge", "--as", "bob", *cxn.show)
    if mika:
        mika.ok("join", invite, "--as", "mika", "--direct")
        mika.ok("expose", str(site.server_port), "--port", "80", "--as", "web")
        invite = cxn.ok("invite")
    cxn.ok("expose", str(site.server_port), "--port", "80", "--as", "web")
    cxn.ok("expose", str(game.getsockname()[1]), "--port", "81", "--udp", "--as", "echo")
    say("\nGive this to alice. It's good for one person, for 10 minutes:\n")
    say(invite + "\n")
    while "alice.lounge" not in cxn.ok("ls"):
        time.sleep(0.5)
    say("alice is in. She should see this number too:\n")
    say("    " + cxn.ok("verify", "alice.lounge") + "\n")
    say("Leave this open until alice's side says to end it.")
    input("Then press Enter. ")
    cxn.ok("leave", "lounge")
    say("Done. Alice's side has the report.")


# What Alice tries.


def fetch(port, path, timeout, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request("POST" if body else "GET", path, body)
        r = c.getresponse()
        h, last, n = hashlib.sha256(), b"", 0
        while True:
            block = r.read(BLOCK)
            if not block:
                break
            n += len(block)
            last += block
            h.update(last[:-32])
            last = last[-32:]
        return n, last, h.digest()
    finally:
        c.close()


def speed(size, start):
    per_s = size / (time.monotonic() - start)
    return f"{per_s / 1e6:.1f} MB/s" if per_s > 1e6 else f"{per_s / 1e3:.0f} KB/s"


def down(port, size, timeout):
    """How fast a download went, if it arrived whole."""
    start = time.monotonic()
    n, told, got = fetch(port, f"/noise/{size}", timeout)
    if n != size + 32 or told != got:
        raise RuntimeError(f"it isn't what bob sent ({n} bytes)")
    return speed(size, start)


def up(port, size, timeout):
    data = os.urandom(size)
    start = time.monotonic()
    _, told, _ = fetch(port, "/", timeout, data)
    if told != hashlib.sha256(data).digest():
        raise RuntimeError("bob got something else")
    return speed(size, start)


def game(port, count, every):
    """Sends small packets on a beat, as a game would."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("127.0.0.1", port))
    s.settimeout(0.5)
    for _ in range(60):  # until there's a tunnel
        s.send(b"first")
        try:
            s.recv(2000)
            break
        except (socket.timeout, ConnectionError):
            pass
    else:
        raise RuntimeError("no answer at all")
    sent, back, order = {}, {}, []

    def hear():
        while True:
            try:
                data = s.recv(2000)
            except socket.timeout:
                if len(sent) == count:
                    return
                continue
            now = time.monotonic()
            if len(data) == 200:
                n = int(data[:8])
                back.setdefault(n, now - sent[n])
                order.append(n)

    t = threading.Thread(target=hear, daemon=True)
    t.start()
    start = time.monotonic()
    for n in range(count):
        time.sleep(max(0, start + n * every - time.monotonic()))
        sent[n] = time.monotonic()
        s.send(b"%08d" % n + b"x" * 192)
    time.sleep(1.5)
    t.join(5)
    if not back:
        raise RuntimeError("everything got lost")
    times = sorted(back.values())
    late = sum(a > b for a, b in zip(order, order[1:]))
    return (f"{100 * (count - len(back)) / count:.1f}% lost, "
            f"{1000 * statistics.median(times):.0f} ms, "
            f"1 in 20 over {1000 * times[len(times) * 19 // 20]:.0f} ms, {late} out of order")


def attempt(what, do):
    try:
        note(what, do())
        return True
    except Exception as e:  # goes in the report, and on with the next
        note(what, scrub(f"{type(e).__name__}: {e}"), ok=False)
        return False


def alice(cxn, args):
    slow = cxn.tor
    size, limit = (3_000_000, 180) if slow else (100_000_000, 120)
    invite = input("Bob's invite: ").strip()

    start = time.monotonic()
    cxn.ok("join", invite, "--as", "alice", *(cxn.show if slow else ["--direct"]))
    note("join", f"{time.monotonic() - start:.1f} s")
    say("\nBob should see this number too:\n")
    say("    " + cxn.ok("verify", "bob.lounge") + "\n")
    same = input("Is it the same? [y/n] ").strip().lower().startswith("y")
    note("number to compare", "same" if same else "DIFFERENT", same)

    def listed():
        got = cxn.ok("ls", "bob.lounge").splitlines()
        if got != ["bob.lounge:80  web", "bob.lounge:81 (UDP)  echo"]:
            raise RuntimeError(f"{got}")
        return "both"

    attempt("what bob shares", listed)
    web, play = cxn.map("bob.lounge:80"), cxn.map("bob.lounge:81", "--udp")

    def outside():
        start = time.monotonic()
        while "outside Tor" not in cxn.ok("ls"):
            fetch(web, "/hello", limit)
            if time.monotonic() - start > 90:
                raise RuntimeError("none after 90 s, so it all goes over Tor")
            time.sleep(1)
        return f"after {time.monotonic() - start:.1f} s"

    if cxn.show and attempt("a link to bob outside Tor", outside):
        slow, size = False, 100_000_000

    def small():
        times = []
        for _ in range(5 if slow else 30):
            start = time.monotonic()
            if fetch(web, "/hello", limit)[1] != b"hi from bob":
                raise RuntimeError("wrong page")
            times.append(1000 * (time.monotonic() - start))
        return f"{statistics.median(times):.0f} ms, slowest {max(times):.0f} ms"

    def many():
        got = queue.Queue()

        def one():
            try:
                got.put(down(web, size // 20, limit))
            except Exception as e:
                got.put(e)

        for _ in range(10):
            threading.Thread(target=one, daemon=True).start()
        for r in [got.get() for _ in range(10)]:
            if isinstance(r, Exception):
                raise r
        return "all whole"

    def closed():
        port = cxn.map("bob.lounge:22")
        try:
            fetch(port, "/", 30)
        except (OSError, http.client.HTTPException):
            return "refused, as it should be"
        raise RuntimeError("something answered at a port bob doesn't share")

    attempt("a small page", small)
    attempt("download", lambda: down(web, size, limit))
    attempt("upload", lambda: up(web, size // 2, limit))
    attempt("ten downloads at once", many)
    attempt("a port that isn't shared", closed)
    attempt("UDP, 50 a second", lambda: game(play, 100 if slow else 500, 0.02))

    def direct():
        port, start = cxn.map("mika.lounge:80"), time.monotonic()
        while True:
            fetch(port, "/hello", limit)
            if re.search(r"mika\.lounge .*direct link", cxn.ok("ls")):
                took = time.monotonic() - start
                return f"after {took:.1f} s, then {down(port, size, limit)}"
            if time.monotonic() - start > 60:
                raise RuntimeError("none after a minute, so it all goes through bob")
            time.sleep(1)

    if not cxn.tor:
        attempt("a direct link to mika", direct)

    # What was cut starts over Tor again.
    slow = cxn.tor
    if not args.no_break:
        say("\nNow cut the network of this machine, Alice's, not Bob's: Wi-Fi off, count to ten, "
            "and on again.")
        input("Press Enter once it's back on. ")

        def again():
            start = time.monotonic()
            while True:
                try:
                    down(web, 100_000, 10 if not slow else 60)
                    return f"works again, {time.monotonic() - start:.0f} s after Enter"
                except Exception:
                    if time.monotonic() - start > (300 if slow else 90):
                        raise
                    time.sleep(1)

        attempt("after a cut", again)
        attempt("UDP after a cut", lambda: game(play, 100, 0.02))

    say("\nBob: press Enter now, to end the network.")

    def over():
        for _ in range(600):
            if "bob.lounge" not in cxn.ok("ls"):
                return "alice heard of it"
            time.sleep(0.5)
        raise RuntimeError("still there after five minutes")

    attempt("the end", over)


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("who", choices=["bob", "alice"])
    p.add_argument("--tor", action="store_true")
    p.add_argument("--show-ip", action="store_true")
    p.add_argument("--cxn", default="cxn")
    p.add_argument("--start", default="", metavar='"..."')
    p.add_argument("--no-break", action="store_true")
    p.add_argument("--mika", default="", help=argparse.SUPPRESS)  # for her `cxn start`
    args = p.parse_args()
    args.tor |= args.show_ip
    cxn = Cxn(args)
    failed = mika = None
    try:
        if args.who == "bob":
            if not args.tor:
                any_port = "0.0.0.0:0" if os.name == "nt" else "[::]:0"
                mika = Cxn(args, args.mika or f"--listen {any_port}")
            bob(cxn, mika)
        else:
            kind = "Tor to meet" if args.show_ip else "Tor" if args.tor else "direct"
            report.append(f"{cxn.ok('--version')}, {kind}, alice on "
                          f"{platform.system()} {platform.release()} {platform.machine()}")
            alice(cxn, args)
    except (KeyboardInterrupt, EOFError):
        failed = "stopped"
    except Exception as e:
        failed = scrub(f"{type(e).__name__}: {e}")
    finally:
        cxn.close()
        if mika:
            mika.close()
    if failed:
        report.append(f"FAIL  {failed}")
        say(f"\n{failed}")
    if args.who == "alice":
        with open("cxn-report.txt", "w") as f:
            f.write("\n".join(report) + "\n")
        say("\nWritten to cxn-report.txt.")
    sys.exit(1 if failed or any(l.startswith("FAIL") for l in report) else 0)


if __name__ == "__main__":
    main()
