#!/usr/bin/env python3
"""Records docs/demo.gif: two people on one machine, over real Tor.

    python3 docs/record.py target/release docs/demo.gif

Everything in it is what the programs really print. Only waiting is cut short.
Needs tor, ffmpeg, and Chrome, which draws the frames."""

import contextlib, fcntl, html, os, pty, re, select, shutil, signal, struct, subprocess, sys, tempfile
import termios, threading, time, unicodedata

COLS, ROWS = 64, 21
STILL = 1.1  # nothing takes longer than this, in seconds
LULL = 1.5  # nor does starting Tor, or joining
PALETTE = ["#1d1f21", "#e06c75", "#98c379", "#e5c07b", "#61afef", "#c678dd", "#56b6c2", "#c8ccd4",
           "#6b7280", "#e06c75", "#98c379", "#e5c07b", "#61afef", "#c678dd", "#56b6c2", "#ffffff"]
FG, BG = "#c8ccd4", "#16181d"
CHROME = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "google-chrome", "chromium"]


def color(n):
    if n < 16:
        return PALETTE[n]
    if n > 231:
        return "#" + f"{8 + 10 * (n - 232):02x}" * 3
    n -= 16
    return "#" + "".join(f"{55 + 40 * v if v else 0:02x}" for v in (n // 36, n // 6 % 6, n % 6))


class Screen:
    """As much of a terminal as ratatui and a shell need."""

    def __init__(self):
        self.main = self.grid = self.blank()
        self.x = self.y = 0
        self.style = (None, None, "")
        self.cursor, self.rest = True, ""

    def blank(self):
        return [[(" ", (None, None, ""))] * COLS for _ in range(ROWS)]

    def feed(self, text):
        text, self.rest = self.rest + text, ""
        i = 0
        while i < len(text):
            c = text[i]
            if c == "\x1b":
                m = re.compile(r"\x1b(?:\[([0-9;:?<>=]*)[ !]?([@-~])|\][^\x07\x1b]*(?:\x07|\x1b\\)|"
                               r"P.*?\x1b\\|[()].|[=>78cDEHM])", re.S).match(text, i)
                if not m:
                    self.rest = text[i:]
                    return
                if m[2]:
                    self.control(m[1], m[2])
                i = m.end()
                continue
            i += 1
            if c == "\r":
                self.x = 0
            elif c == "\n":
                self.down()
            elif c == "\b":
                self.x = max(0, self.x - 1)
            elif c >= " ":
                self.put(c)

    def down(self):
        if self.y == ROWS - 1:
            self.grid.pop(0)
            self.grid.append([(" ", (None, None, ""))] * COLS)
        else:
            self.y += 1

    def put(self, c):
        if unicodedata.combining(c) or c in "\ufe0f\u200d":
            return
        wide = unicodedata.east_asian_width(c) in "WF"
        if self.x + wide >= COLS:
            self.x = 0
            self.down()
        self.grid[self.y][self.x] = (c, self.style)
        self.x += 1
        if wide:
            self.grid[self.y][self.x] = ("", self.style)
            self.x += 1

    def control(self, args, what):
        if args[:1] in ("?", "<", ">", "="):
            if args == "?25":
                self.cursor = what == "h"
            if args == "?1049":
                if what == "h":
                    self.kept, self.grid = (self.x, self.y), self.blank()
                else:
                    self.grid, (self.x, self.y) = self.main, self.kept
            return
        n = [int(a or 0) for a in args.replace(":", ";").split(";")]
        one = max(1, n[0])
        empty = (" ", (None, self.style[1], ""))
        row = self.grid[self.y]
        if what in "Hf":
            self.y = min(ROWS, one) - 1
            self.x = min(COLS, max(1, n[1] if len(n) > 1 else 1)) - 1
        elif what == "A":
            self.y = max(0, self.y - one)
        elif what == "B":
            self.y = min(ROWS - 1, self.y + one)
        elif what == "C":
            self.x = min(COLS - 1, self.x + one)
        elif what == "D":
            self.x = max(0, self.x - one)
        elif what == "G":
            self.x = min(COLS, one) - 1
        elif what == "K":
            row[self.x if n[0] == 0 else 0:COLS] = [empty] * (COLS - (self.x if n[0] == 0 else 0))
        elif what == "J":
            if n[0] == 0:
                row[self.x:] = [empty] * (COLS - self.x)
            for r in self.grid[self.y + 1 if n[0] == 0 else 0:]:
                r[:] = [empty] * COLS
        elif what == "m":
            self.sgr(n)

    def sgr(self, n):
        fg, bg, more = self.style
        while n:
            v = n.pop(0)
            if v == 0:
                fg, bg, more = None, None, ""
            elif v in (1, 2, 3, 4, 7):
                more += {1: "b", 2: "d", 3: "i", 4: "u", 7: "r"}[v]
            elif v in (22, 23, 24, 27):
                more = re.sub({22: "[bd]", 23: "i", 24: "u", 27: "r"}[v], "", more)
            elif v in (38, 48) and n:
                kind = n.pop(0)
                c = color(n.pop(0)) if kind == 5 else "#%02x%02x%02x" % tuple(n.pop(0) for _ in "rgb")
                fg, bg = (c, bg) if v == 38 else (fg, c)
            elif v == 39:
                fg = None
            elif v == 49:
                bg = None
            elif 30 <= v < 38 or 90 <= v < 98:
                fg = color(v - 30 if v < 38 else v - 82)
            elif 40 <= v < 48 or 100 <= v < 108:
                bg = color(v - 40 if v < 48 else v - 92)
        self.style = fg, bg, more

    def text(self):
        return "\n".join("".join(c for c, _ in r) for r in self.grid)

    def draw(self):
        out = []
        for y, r in enumerate(self.grid):
            line = ""
            for x, (c, (fg, bg, more)) in enumerate(r):
                if not c:
                    continue
                if ("r" in more) != (self.cursor and (x, y) == (self.x, self.y)):
                    fg, bg = bg or BG, fg or FG
                css = (f"color:{fg};" if fg else "") + (f"background:{bg};" if bg else "")
                css += "font-weight:700;" * ("b" in more) + "opacity:.6;" * ("d" in more)
                css += "font-style:italic;" * ("i" in more)
                wide = ";width:2ch" if x + 1 < COLS and not r[x + 1][0] else ""
                line += f'<i style="{css}{wide}">{html.escape(c)}</i>'
            out.append(f"<p>{line}</p>")
        return "".join(out)


class Person:
    def __init__(self, name, bins, home):
        self.name, self.screen = name, Screen()
        os.makedirs(home)
        self.home, self.env = home, {"HOME": home, "PATH": f"{bins}:{os.environ['PATH']}", "TERM": "xterm-256color",
                                     "PS1": "$ ", "LANG": "en_US.UTF-8", "BASH_SILENCE_DEPRECATION_WARNING": "1"}
        self.pid, self.fd = pty.fork()
        if not self.pid:
            os.chdir(home)
            os.execve("/bin/bash", ["bash", "--norc", "--noprofile"], self.env)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))

    def run(self, *args):
        subprocess.run(["commx", *args], env=self.env, cwd=self.home, capture_output=True,
                       executable=shutil.which("commx", path=self.env["PATH"]), timeout=10)


class Film:
    def __init__(self, *people):
        self.people, self.frames, self.lock = people, [], threading.Lock()
        self.on = True
        self.waits = []
        self.thread = threading.Thread(target=self.watch)
        self.thread.start()

    def watch(self):
        fds = {p.fd: p for p in self.people}
        decoders = {fd: __import__("codecs").getincrementaldecoder("utf-8")("replace") for fd in fds}
        while self.on:
            ready = select.select(list(fds), [], [], 0.05)[0]
            # What belongs together comes together.
            time.sleep(0.02)
            with self.lock:
                for fd in ready:
                    try:
                        fds[fd].screen.feed(decoders[fd].decode(os.read(fd, 1 << 16)))
                    except OSError:
                        fds.pop(fd)
                if ready:
                    self.frames.append((time.monotonic(), [p.screen.draw() for p in self.people]))

    def until(self, who, pattern, limit=240):
        end = time.monotonic() + limit
        while time.monotonic() < end:
            with self.lock:
                m = re.search(pattern, who.screen.text())
            if m:
                return m
            time.sleep(0.05)
        raise SystemExit(f"{who.name} never saw {pattern}:\n{who.screen.text()}")

    @contextlib.contextmanager
    def waiting(self):
        """All of this takes LULL in the film at most."""
        start = time.monotonic()
        yield
        self.waits.append((start, time.monotonic()))

    def both(self, lines):
        """Each types their line, at the same time."""
        ts = [threading.Thread(target=self.type, args=x) for x in lines]
        [t.start() for t in ts]
        [t.join() for t in ts]

    def type(self, who, text, each=0.04):
        for c in text:
            os.write(who.fd, c.encode())
            time.sleep(each)
        time.sleep(0.35)
        os.write(who.fd, b"\r")

    def stop(self):
        self.on = False
        self.thread.join()


def invite(text):
    """It's spread over several rows, between the borders."""
    rows = [r.strip("│┃| ").strip() for r in text.split("\n")]
    at = max(i for i, r in enumerate(rows) if "cx1:" in r)
    code = rows[at][rows[at].index("cx1:"):]
    for r in rows[at + 1:]:
        if not re.fullmatch(r"[a-z2-7]+", r):
            break
        code += r
    return code


def play(film, bob, alice):
    time.sleep(0.4)
    film.both([(bob, "commx --tor"), (alice, "commx --tor")])
    with film.waiting():
        for p in (bob, alice):
            film.until(p, "tor ready")
    film.both([(bob, "/alias new bob --ephemeral"), (alice, "/alias new alice --ephemeral")])
    for p in (bob, alice):
        film.until(p, f"'{p.name}' ready")
    film.type(bob, "/room new lounge")
    film.until(bob, "cx1:")
    time.sleep(1.2)
    with film.lock:
        code = invite(bob.screen.text())
    os.write(alice.fd, f"\x1b[200~/join {code}\x1b[201~".encode())
    time.sleep(0.6)
    os.write(alice.fd, b"\r")
    with film.waiting():
        film.until(alice, r"(?s)#lounge.*(alice.*bob|bob.*alice)")
    time.sleep(0.8)
    film.type(bob, "hey! no server, no account, just us")
    film.until(alice, "just us")
    film.type(alice, "and nobody can look this up later?")
    film.until(bob, "up later")
    film.type(bob, "nope. watch")
    film.until(alice, "watch")
    time.sleep(0.8)
    film.type(bob, "/nuke")
    film.until(alice, "nuked", 30)
    time.sleep(1)


PAGE = """<!doctype html><meta charset=utf-8><style>
body{margin:0;background:#0d0f12;padding:18px;display:flex;gap:18px;width:max-content}
div{background:%s;border-radius:10px;overflow:hidden}
h1{font:600 15px -apple-system,sans-serif;color:#8a919e;background:#22252c;margin:0;padding:8px 14px}
section{padding:10px 12px}
p,i{font:15px/20px Menlo,"DejaVu Sans Mono",monospace;margin:0}
p{white-space:pre;color:%s;height:20px}
i{font-style:normal;display:inline-block;width:1ch;height:20px;vertical-align:top}
</style>""" % (BG, FG)


def render(frames, waits, people, out):
    # Waiting is cut short, and what didn't change isn't drawn twice.
    shots = []
    for (t, now), (after, _) in zip(frames, frames[1:] + [(frames[-1][0] + 3, None)]):
        wait = min(after - t, STILL)
        for start, end in waits:
            if start <= t < end:
                wait = (after - t) * min(1, LULL / (end - start))
        if shots and shots[-1][0] == now:
            shots[-1][1] = min(shots[-1][1] + wait, STILL)
        elif shots and shots[-1][1] < 0.07:
            shots[-1] = [now, shots[-1][1] + wait]
        else:
            shots.append([now, wait])
    shots[-1][1] = 3
    chrome = next(c for c in CHROME if shutil.which(c))
    with tempfile.TemporaryDirectory() as d:
        def shoot(i):
            page = PAGE + "".join(f"<div><h1>{p.name}</h1><section>{s}</section></div>"
                                  for p, s in zip(people, shots[i][0]))
            with open(f"{d}/{i}.html", "w") as f:
                f.write(page)
            subprocess.run([chrome, "--headless=new", f"--user-data-dir={d}/chrome{i % 6}",
                            "--hide-scrollbars", f"--window-size={SIZE}", "--no-first-run",
                            f"--screenshot={d}/{i}.png", f"file://{d}/{i}.html"],
                           check=True, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)

        def some(n):
            for i in range(n, len(shots), 6):
                shoot(i)
        threads = [threading.Thread(target=some, args=(n,)) for n in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        with open(f"{d}/list", "w") as f:
            for i, (_, wait) in enumerate(shots):
                f.write(f"file '{i}.png'\nduration {wait:.2f}\n")
            f.write(f"file '{len(shots) - 1}.png'\n")
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "concat", "-i", f"{d}/list", "-vf",
                        "fps=12,split[a][b];[a]palettegen=max_colors=64:stats_mode=diff[p];"
                        "[b][p]paletteuse=dither=none:diff_mode=rectangle", "-loop", "0", out],
                       check=True)
        if keep := os.environ.get("KEEP"):
            shutil.copytree(d, keep, ignore=shutil.ignore_patterns("chrome*"), dirs_exist_ok=True)
    print(f"{len(shots)} frames, {sum(w for _, w in shots):.0f} s, {os.path.getsize(out) >> 10} KiB")


SIZE = "1260,514"


def main():
    bins, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    home = tempfile.mkdtemp(prefix="cxdemo-", dir="/tmp")
    bob, alice = (Person(n, bins, f"{home}/{n}") for n in ("bob", "alice"))
    film = Film(bob, alice)
    try:
        play(film, bob, alice)
    finally:
        film.stop()
        # With a room open, the daemon would stay.
        for p in (bob, alice):
            p.run("nuke")
        for p in (bob, alice):
            # The shell and what runs in it. The daemon goes by itself.
            os.close(p.fd)
            try:
                os.kill(p.pid, signal.SIGHUP)
            except ProcessLookupError:
                pass
            os.waitpid(p.pid, 0)
        time.sleep(4)
        shutil.rmtree(home, ignore_errors=True)
    render(film.frames, film.waits, (bob, alice), out)


if __name__ == "__main__":
    main()
