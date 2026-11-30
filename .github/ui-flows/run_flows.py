#!/usr/bin/env python3
"""Flow tests of the desktop app on a Linux runner (the part `flows` of UI screenshots).

Each file NAME.flow in this folder is one flow: a person's task from start to end, as
lines of steps. The driver opens the real window of the tour example
(examples/screenshots.rs of the ref under test) on a scratch HOME under Xvfb and sends
it real pointer and key events through the live mode of the tour (`APASSY_TOUR_LIVE`):
one batch of steps, then a capture of the window, then the next batch. It finds a
button by its text on the screen (tesseract), so a flow says `tap "Add Login"` and not
a position.

Synthetic data only. Nothing here may reach a hosted service: a flow that needs Connect
or a relay uses the in-process fakes of the tour scenes (127.0.0.1), and the workflow
maps the hosted names to 127.0.0.1 before this script runs.

    run_flows.py --flows DIR --out SHOTS_DIR --logs LOGS_DIR [--only a,b]
    run_flows.py --ocr IMAGE [TEXT]        print the text of an image, or find TEXT in it

Environment: APASSY_TOUR_BIN (the tour example). See README.md in this folder for the
steps of a flow file.
"""

import argparse
import difflib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

PASS = "screenshots-demo-passphrase"  # the passphrase of the seeded vault of the tour
WIDTH, HEIGHT = 1180, 740  # the window of the tour; its unlock click needs this size
SIDE = 600  # the screen right of the main window, where the other windows of the app wait
FIELD_LABEL_WIDTH = 148  # a form row: the label column (kit.rs), then the control
OWNER_CHECK = "Confirm that it is you"  # the title of the owner check (owner_check_view.rs)
TOUR_STEPS = {
    "click", "type", "paste", "key", "scroll", "wait", "size", "ask", "scene", "paste-code",
    "connect-phone", "access", "embed", "minimize", "restore", "brain-host",
}


# ---------------------------------------------------------------- text on the screen


class Word:
    __slots__ = ("text", "x0", "y0", "x1", "y1", "conf")

    def __init__(self, text, x0, y0, x1, y1, conf):
        self.text, self.x0, self.y0, self.x1, self.y1, self.conf = text, x0, y0, x1, y1, conf

    @property
    def cy(self):
        return (self.y0 + self.y1) / 2


# Several readings of each capture, tried in this order until one finds the text: the
# labels of filled buttons (white on the accent colour, read one button at a time), then
# the whole window in colour at two sizes and in grey. Small text on a tinted sheet,
# blue link text and white button labels are each found by some and not by others.
READINGS = ("fills", "colour3", "colour4", "grey3")
GREY_PROFILE = "/System/Library/ColorSync/Profiles/Generic Gray Gamma 2.2 Profile.icc"


def tesseract_words(image: Path, factor: float, page_mode: str, dx=0.0, dy=0.0) -> list:
    out = subprocess.run(["tesseract", str(image), "stdout", "--psm", page_mode, "tsv"],
                         capture_output=True, text=True)
    words = []
    for line in out.stdout.splitlines()[1:]:
        cols = line.split("\t")
        if len(cols) < 12 or not cols[11].strip():
            continue
        try:
            conf = float(cols[10])
            left, top, width, height = (int(cols[i]) for i in (6, 7, 8, 9))
        except ValueError:
            continue
        if conf < 25:
            continue
        words.append(Word(cols[11].strip(), dx + left / factor, dy + top / factor,
                          dx + (left + width) / factor, dy + (top + height) / factor, conf))
    return words


def fill_kind(r, g, b):
    if b > 225 and r < 70 and 80 < g < 150:
        return 1  # the accent blue of a main button
    if r > 220 and g < 90 and b < 90:
        return 2  # the red of a destructive button
    return 0


def filled_boxes(width, height, raw) -> list:
    """The filled rectangles of the capture: (x0, y0, x1, y1)."""
    active, done = [], []
    for y in range(height):
        base = y * width * 3
        runs, x = [], 0
        while x < width:
            i = base + x * 3
            kind = fill_kind(raw[i], raw[i + 1], raw[i + 2])
            if not kind:
                x += 4
                continue
            x0 = x
            while x0 > 0 and fill_kind(*raw[base + (x0 - 1) * 3:base + x0 * 3]) == kind:
                x0 -= 1
            x1 = x
            while True:
                while x1 + 1 < width and fill_kind(*raw[base + (x1 + 1) * 3:base + (x1 + 2) * 3]) == kind:
                    x1 += 1
                # The label of a button breaks the fill: go on after a short gap.
                for ahead in range(2, 15):
                    j = base + (x1 + ahead) * 3
                    if x1 + ahead < width and fill_kind(raw[j], raw[j + 1], raw[j + 2]) == kind:
                        x1 += ahead
                        break
                else:
                    break
            if x1 - x0 >= 36:
                runs.append((x0, x1, kind))
            x = x1 + 4
        following = []
        for x0, x1, kind in runs:
            for box in active:
                if box[4] == kind and box[3] == y - 1 and \
                        min(x1, box[2]) - max(x0, box[0]) >= 0.8 * min(x1 - x0, box[2] - box[0]):
                    box[0], box[2], box[3] = min(box[0], x0), max(box[2], x1), y
                    following.append(box)
                    break
            else:
                following.append([x0, y, x1, y, kind])
        done += [box for box in active if not any(box is other for other in following)]
        active = following
    done += active
    return [tuple(box[:4]) for box in done if 16 <= box[3] - box[1] < 44]


class Screen:
    """One capture of the window and what can be read in it."""

    def __init__(self, png: Path):
        self.png = png
        self.cache = {}

    def reading(self, name: str) -> list:
        if name not in self.cache:
            self.cache[name] = self.read(name)
        return self.cache[name]

    def read(self, name: str) -> list:
        tmp = self.png.with_name(f"{self.png.stem}.{name}.png")
        try:
            if name == "fills":
                return self.fills(tmp)
            mode, factor = name[:-1], int(name[-1])
            page_mode = "6" if mode == "grey" else "11"
            if shutil.which("convert"):
                grey = ["-colorspace", "Gray"] if mode == "grey" else []
                subprocess.run(["convert", str(self.png), *grey, "-resize", f"{factor * 100}%",
                                str(tmp)], check=True)
            else:
                # A Mac without ImageMagick (a local check of the text search only).
                width = int(subprocess.run(["sips", "-g", "pixelWidth", str(self.png)],
                                           capture_output=True, text=True).stdout.split()[-1])
                step = self.png
                if mode == "grey":
                    step = tmp.with_name(tmp.stem + ".g.png")
                    subprocess.run(["sips", "-m", GREY_PROFILE, str(self.png), "--out", str(step)],
                                   capture_output=True)
                subprocess.run(["sips", "--resampleWidth", str(width * factor), str(step),
                                "--out", str(tmp)], capture_output=True)
                if step != self.png:
                    step.unlink(missing_ok=True)
            return tesseract_words(tmp, factor, page_mode)
        finally:
            tmp.unlink(missing_ok=True)

    def fills(self, tmp: Path) -> list:
        if not shutil.which("convert"):
            return []
        with open(self.png, "rb") as fh:
            head = fh.read(24)
        width, height = int.from_bytes(head[16:20], "big"), int.from_bytes(head[20:24], "big")
        raw = subprocess.run(["convert", str(self.png), "-depth", "8", "rgb:-"],
                             capture_output=True, check=True).stdout
        if len(raw) < width * height * 3:
            return []
        words = []
        for x0, y0, x1, y1 in filled_boxes(width, height, raw):
            # Without the round corners, dark label on a light ground, five times the size.
            w, h = x1 - x0 + 1 - 12, y1 - y0 + 1 - 4
            if w < 20 or h < 10:
                continue
            subprocess.run(["convert", str(self.png), "-crop", f"{w}x{h}+{x0 + 6}+{y0 + 2}", "+repage",
                            "-negate", "-colorspace", "Gray", "-resize", "500%", str(tmp)], check=True)
            out = subprocess.run(["tesseract", str(tmp), "stdout", "--psm", "7"],
                                 capture_output=True, text=True).stdout
            label = re.sub(r"^[|l1]\s+(?=[A-Z])", "I ", " ".join(out.split()))
            if plain(label):
                words.append(Word(label, x0, y0, x1, y1, 90.0))
        return words


def lines_of(words: list) -> list:
    """Words in reading order, as lines: lists of words whose centres share a height."""
    lines = []
    for word in sorted(words, key=lambda w: (w.cy, w.x0)):
        height = word.y1 - word.y0
        for line in lines:
            first = line[0]
            shared = min(first.y1, word.y1) - max(first.y0, word.y0)
            small = max(1.0, min(first.y1 - first.y0, height))
            if abs(first.cy - word.cy) <= 6 or (shared >= 0.55 * small and abs(first.cy - word.cy) <= 12):
                line.append(word)
                break
        else:
            lines.append([word])
    for line in lines:
        line.sort(key=lambda w: w.x0)
    lines.sort(key=lambda line: (round(line[0].cy), line[0].x0))
    return lines


def plain(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def find_text(screen: Screen, text: str, box=None, every=False) -> list:
    """Every place where `text` stands on one line: (x, y, x0, y0, x1, y1) with the centre
    first, top to bottom. A match that stands alone (a button, a row title) comes before
    one inside a longer phrase, an exact match before a near one. The readings are tried
    in turn until one has a match that stands alone; `every` asks all of them."""
    want = plain(text)
    if not want:
        return []
    ranks = {0: [], 1: [], 2: []}
    nearness = {}
    for name in READINGS:
        for line in lines_of(screen.reading(name)):
            for start in range(len(line)):
                got = ""
                for end in range(start, len(line)):
                    if end > start and line[end].x0 - line[end - 1].x1 > 28:
                        break  # another column
                    got += plain(line[end].text)
                    if not got:
                        continue
                    if len(got) > len(want) + 2:
                        break
                    span = [w for w in line[start:end + 1] if plain(w.text)]
                    x0, x1 = span[0].x0, span[-1].x1
                    y0, y1 = min(w.y0 for w in span), max(w.y1 for w in span)
                    hit = ((x0 + x1) / 2, (y0 + y1) / 2, x0, y0, x1, y1)
                    if box and not (box[0] <= hit[0] <= box[2] and box[1] <= hit[1] <= box[3]):
                        continue
                    before = start > 0 and plain(line[start - 1].text) and \
                        line[start].x0 - line[start - 1].x1 <= 12
                    after = end + 1 < len(line) and plain(line[end + 1].text) and \
                        line[end + 1].x0 - line[end].x1 <= 12
                    if got == want:
                        ranks[1 if (before or after) else 0].append(hit)
                    elif len(want) >= 5 and abs(len(got) - len(want)) <= 2:
                        ratio = difflib.SequenceMatcher(None, got, want).ratio()
                        if ratio >= 0.84:
                            ranks[2].append(hit)
                            nearness[hit] = max(ratio, nearness.get(hit, 0))
        if ranks[0] and not every:
            break
    hits = []
    for rank in (0, 1, 2):
        for hit in sorted(ranks[rank], key=lambda h: h[4] - h[2]):
            if not any(abs(hit[0] - h[0]) <= 24 and abs(hit[1] - h[1]) <= 7 for h in hits):
                hits.append(hit)
        if hits and rank == 0:
            break  # matches that stand alone: the others are parts of longer texts
    if hits and all(hit in nearness for hit in hits) and not any(ranks[0]) and not any(ranks[1]):
        # Only near matches: the nearest first.
        hits.sort(key=lambda h: -nearness[h])
    else:
        hits.sort(key=lambda h: (round(h[1] / 4), h[0]))
    return hits


def screen_text(screen: Screen) -> str:
    """The text of the window, one line of the screen per line (y, x, words), then the
    labels of the filled buttons."""
    out = []
    for line in lines_of(screen.reading("colour3")):
        parts, last = [], None
        for word in line:
            gap = "   " if last is not None and word.x0 - last > 28 else " "
            parts.append((gap if parts else "") + word.text)
            last = word.x1
        out.append(f"{int(line[0].cy):4d} {int(line[0].x0):4d}  " + "".join(parts))
    for word in sorted(screen.reading("fills"), key=lambda w: (w.cy, w.x0)):
        out.append(f"{int(word.cy):4d} {int(word.x0):4d}  [button] {word.text}")
    return "\n".join(out) + "\n"


def owner_check_on(screen: Screen) -> bool:
    """True when the owner check shows: its title, its hint, or a Passphrase field with
    the filled button Confirm (the title of a dimmed sheet is not always read)."""
    if find_text(screen, OWNER_CHECK) or find_text(screen, "Type your vault passphrase"):
        return True
    confirm = any(plain(word.text) == "confirm" for word in screen.reading("fills"))
    return confirm and bool(find_text(screen, "Passphrase", every=True))


# ---------------------------------------------------------------- one window


class Failure(Exception):
    pass


class Actor:
    """One window of the tour on its own X server and its own scratch HOME."""

    def __init__(self, name, options, run):
        self.name, self.options, self.run = name, options, run
        self.home = run.homes.setdefault(options.get("home", name), None)
        self.proc = self.xvfb = None
        self.display = None
        self.lines = []
        self.steps_sent = 0
        self.live = None
        self.main = None
        self.others = []

    # -- start and stop

    def start(self):
        run, opt = self.run, self.options
        key = opt.get("home", self.name)
        if run.homes[key] is None:
            home = run.work / f"h-{key}"
            home.mkdir(mode=0o700)
            run.homes[key] = home
            seed = opt.get("seed", "seed")
            if seed != "none":
                done = subprocess.run([run.tour, seed, str(home)], env=self.env(home),
                                      capture_output=True, text=True)
                if done.returncode != 0:
                    raise Failure(f"{self.name}: the {seed} command failed: {done.stderr[-400:]}")
        self.home = run.homes[key]
        self.display = run.next_display()
        self.xvfb = subprocess.Popen(
            ["Xvfb", self.display, "-screen", "0", f"{WIDTH + SIDE}x{HEIGHT}x24", "-nolisten", "tcp"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            if subprocess.run(["xdotool", "getdisplaygeometry"], env=self.xenv(),
                              capture_output=True).returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise Failure(f"{self.name}: Xvfb did not start")
        self.live = run.work / f"live-{self.name}-{run.count()}"
        self.live.mkdir()
        empty = run.work / "no-steps.txt"
        empty.write_text("")
        env = self.env(self.home)
        env.update({"APASSY_TOUR_LIVE": str(self.live), "APASSY_TOUR": str(empty),
                    "APASSY_TOUR_HOME": str(self.home), "APASSY_SNAP_DIR": str(run.work),
                    "DISPLAY": self.display, "LIBGL_ALWAYS_SOFTWARE": "1"})
        if opt.get("raw") or opt.get("seed") == "none":
            env["APASSY_TOUR_RAW"] = "1"
        if "scene" in opt:
            env["APASSY_TOUR_SCENE"] = opt["scene"]
            env.pop("APASSY_TOUR", None)
        if "relay" in opt:
            env["APASSY_TOUR_RELAY"] = opt["relay"]
        if "connect" in opt:
            # The fake Connect of another window of this flow.
            other = run.actors[opt["connect"]]
            env["APASSY_CONNECT_URL"] = other.fake_url()
        for pair in opt.get("env", "").split(","):
            if "=" in pair:
                k, v = pair.split("=", 1)
                env[k] = run.fill(v)
        log = open(run.logs / f"{run.flow}-{self.name}-app.log", "ab")
        self.proc = subprocess.Popen([run.tour, "run"], cwd=run.work, env=env, text=True,
                                     stdout=subprocess.PIPE, stderr=log)
        threading.Thread(target=self.read_output, daemon=True).start()
        self.place_window()
        self.wait_idle(60)

    def env(self, home):
        env = {k: v for k, v in os.environ.items()
               if k not in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "WAYLAND_DISPLAY")}
        env.update({"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
                    "XDG_DATA_HOME": str(home / ".local/share"),
                    # A window outside a scene has no Connect: the name answers nothing.
                    "APASSY_CONNECT_URL": "http://127.0.0.1:9"})
        return env

    def xenv(self):
        env = dict(os.environ)
        env["DISPLAY"] = self.display
        return env

    def read_output(self):
        for line in self.proc.stdout:
            self.lines.append(line.rstrip("\n"))

    def fake_url(self):
        for _ in range(100):
            for line in self.lines:
                found = re.search(r"scene \S+ on (http://127\.0\.0\.1:\d+)", line)
                if found:
                    return found.group(1)
            time.sleep(0.1)
        raise Failure(f"{self.name}: the scene printed no address")

    def place_window(self):
        """The main window at 0,0 with the keyboard focus; every other window right of it."""
        best = None
        for _ in range(300):
            if self.proc.poll() is not None:
                raise Failure(f"{self.name}: the window closed at the start")
            ids = subprocess.run(["xdotool", "search", "--onlyvisible", "--pid", str(self.proc.pid)],
                                 env=self.xenv(), capture_output=True, text=True).stdout.split()
            area = 0
            for wid in ids:
                geo = subprocess.run(["xdotool", "getwindowgeometry", "--shell", wid],
                                     env=self.xenv(), capture_output=True, text=True).stdout
                size = dict(part.split("=") for part in geo.split() if "=" in part)
                got = int(size.get("WIDTH", 0)) * int(size.get("HEIGHT", 0))
                if got > area:
                    best, area = wid, got
            if best and area >= WIDTH * HEIGHT // 2:
                break
            time.sleep(0.1)
        else:
            raise Failure(f"{self.name}: no window")
        self.main = best
        subprocess.run(["xdotool", "windowmove", best, "0", "0"], env=self.xenv(), capture_output=True)
        self.tidy()
        subprocess.run(["xdotool", "windowfocus", best], env=self.xenv(), capture_output=True)

    def tidy(self):
        """Every other window of the app (the small question window) right of the main one,
        outside the part of the screen that a capture of the main window takes."""
        if not self.proc or self.proc.poll() is not None:
            return False
        ids = subprocess.run(["xdotool", "search", "--onlyvisible", "--pid", str(self.proc.pid)],
                             env=self.xenv(), capture_output=True, text=True).stdout.split()
        down, moved = 0, False
        self.others = []
        for wid in ids:
            if wid == self.main:
                continue
            geo = subprocess.run(["xdotool", "getwindowgeometry", "--shell", wid],
                                 env=self.xenv(), capture_output=True, text=True).stdout
            size = dict(part.split("=") for part in geo.split() if "=" in part)
            if int(size.get("WIDTH", 0)) * int(size.get("HEIGHT", 0)) < 400:
                continue  # a helper window of the toolkit
            self.others.append(wid)
            if int(size.get("X", 0)) != WIDTH + 20 or int(size.get("Y", -1)) != down:
                subprocess.run(["xdotool", "windowmove", wid, str(WIDTH + 20), str(down)],
                               env=self.xenv(), capture_output=True)
                moved = True
            down += int(size.get("HEIGHT", 0)) + 10
        return moved

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.send(["quit"], wait=False)
                self.proc.wait(timeout=8)
            except (subprocess.TimeoutExpired, Failure):
                self.proc.kill()
        if self.xvfb:
            self.xvfb.kill()
        self.proc = self.xvfb = None

    # -- steps

    def wait_idle(self, timeout):
        end = time.time() + timeout
        done = self.live / "done"
        while time.time() < end:
            if self.proc.poll() is not None:
                raise Failure(f"{self.name}: the window closed (status {self.proc.returncode})")
            if done.exists() and not (self.live / "next.txt").exists():
                return
            time.sleep(0.05)
        raise Failure(f"{self.name}: the window took no more steps within {timeout} s")

    def send(self, steps, wait=True, timeout=180):
        if not self.proc or self.proc.poll() is not None:
            raise Failure(f"{self.name}: the window is not open")
        self.wait_idle(60)
        (self.live / "done").unlink(missing_ok=True)
        part = self.live / "next.part"
        part.write_text("\n".join(steps) + "\n")
        part.rename(self.live / "next.txt")
        self.steps_sent += len(steps)
        if wait:
            self.wait_idle(timeout)
            time.sleep(0.35)

    def capture(self, path: Path, side=False):
        if self.tidy():
            # The main window draws again the part that the other window covered.
            time.sleep(0.8)
        crop = f"{SIDE}x{HEIGHT}+{WIDTH}+0" if side else f"{WIDTH}x{HEIGHT}+0+0"
        subprocess.run(["import", "-window", "root", "-crop", crop, "+repage", str(path)],
                       env=self.xenv(), check=True, capture_output=True)

    def xtype(self, text=None, key=None):
        """Keys of the X server for the other window of the app (the small question
        window): it gets the keyboard focus, then the main window gets it back."""
        self.tidy()
        if not self.others:
            return False
        subprocess.run(["xdotool", "windowfocus", self.others[0]], env=self.xenv(), capture_output=True)
        time.sleep(0.2)
        if text is not None:
            subprocess.run(["xdotool", "type", "--delay", "20", text], env=self.xenv(), capture_output=True)
        if key:
            subprocess.run(["xdotool", "key", key], env=self.xenv(), capture_output=True)
        time.sleep(0.4)
        subprocess.run(["xdotool", "windowfocus", self.main], env=self.xenv(), capture_output=True)
        return True

    def xclick(self, x, y):
        """A click of the X server, for a window that the tour cannot reach (any window
        but the main one). Then the pointer goes back over the main window."""
        subprocess.run(["xdotool", "mousemove", str(x), str(y), "click", "1"],
                       env=self.xenv(), capture_output=True)
        time.sleep(0.6)
        subprocess.run(["xdotool", "mousemove", str(WIDTH - 3), str(HEIGHT - 3)],
                       env=self.xenv(), capture_output=True)

    def clipboard(self):
        try:
            out = subprocess.run(["xclip", "-o", "-selection", "clipboard"], env=self.xenv(),
                                 capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            return ""
        return out.stdout.strip()


# ---------------------------------------------------------------- one flow


class Run:
    def __init__(self, flow_file: Path, out: Path, logs: Path, tour: str):
        self.flow = flow_file.stem
        self.file, self.out, self.logs, self.tour = flow_file, out, logs, tour
        self.work = Path(tempfile.mkdtemp(prefix="af-", dir="/tmp"))
        self.homes, self.actors, self.vars = {}, {}, {"TMP": str(self.work), "PASS": PASS}
        self.shots = self.checks = self.failed_checks = self.misses = 0
        self.steps = []
        self.started = 0
        self.problem = None
        self.title = ""

    _display = [110]

    def next_display(self):
        while Path(f"/tmp/.X11-unix/X{Run._display[0]}").exists():
            Run._display[0] += 1
        Run._display[0] += 1
        return f":{Run._display[0] - 1}"

    def count(self):
        self.started += 1
        return self.started

    def fill(self, text):
        return re.sub(r"\$\{?([A-Z][A-Z0-9_]*)\}?", lambda m: self.vars.get(m.group(1), m.group(0)), text)

    def record(self, n, line, ok, detail=""):
        self.steps.append({"n": n, "step": line, "ok": ok, "detail": detail})
        mark = "ok " if ok else "MISS"
        print(f"  {mark} {n:3d}  {line}" + (f"   -> {detail}" if detail else ""), flush=True)

    def look(self, actor, label=None, side=False, rest=True):
        """Capture the window of `actor` and read its text. With a label, keep the image.
        `side`: the other windows of the app, right of the main one."""
        if label:
            self.shots += 1
            path = self.out / f"flow-{self.flow}-{self.shots:02d}-{label}.png"
        else:
            path = self.work / f"look-{actor.name}.png"
        if label and rest and not side:
            # Rest the pointer where nothing reacts: no row or button shows a hover.
            actor.send([f"scroll {WIDTH - 3} {HEIGHT - 3} 0"])
        actor.capture(path, side)
        screen = Screen(path)
        if label:
            text_dir = self.logs / self.flow
            text_dir.mkdir(parents=True, exist_ok=True)
            (text_dir / f"{self.shots:02d}-{label}.txt").write_text(screen_text(screen))
        return screen

    def find(self, actor, text, opts, tries=4, every=False):
        box = None
        if "in" in opts:
            box = [float(v) for v in opts["in"].split(",")]
        hits = []
        for attempt in range(tries):
            screen = self.look(actor)
            hits = find_text(screen, text, box, every or "row" in opts)
            if "row" in opts:
                # Only a match on the line of this other text.
                rows = find_text(screen, opts["row"], None, True)
                hits = [h for h in hits if any(abs(h[1] - r[1]) <= 16 for r in rows)]
            if hits:
                break
            time.sleep(0.8)
        return hits

    def run(self):
        print(f"::group::flow {self.flow}", flush=True)
        started = time.time()
        try:
            self.play()
        except Failure as failure:
            self.problem = str(failure)
            print(f"  STOP {failure}", flush=True)
        except Exception as error:  # a fault of this script, not of the app
            self.problem = f"driver error: {error!r}"
            print(f"  STOP {self.problem}", flush=True)
        finally:
            for actor in self.actors.values():
                if actor.proc and actor.proc.poll() is None:
                    try:
                        self.look(actor, "end-" + actor.name.lower())
                    except Exception:
                        pass
                actor.stop()
            for name, actor in self.actors.items():
                (self.logs / f"{self.flow}-{name}-stdout.log").write_text("\n".join(actor.lines) + "\n")
            shutil.rmtree(self.work, ignore_errors=True)
        took = int(time.time() - started)
        state = "ok" if not self.problem and not self.misses and not self.failed_checks else "NOT CLEAN"
        line = (f"flow {self.flow}: {state}: {self.shots} images, {len(self.steps)} steps, "
                f"{self.misses} not found, {self.checks - self.failed_checks}/{self.checks} checks, {took} s"
                + (f"; stopped: {self.problem}" if self.problem else ""))
        print(line, flush=True)
        print("::endgroup::", flush=True)
        (self.logs / f"{self.flow}-steps.json").write_text(json.dumps(
            {"flow": self.flow, "title": self.title, "summary": line, "steps": self.steps}, indent=1))
        return line

    def play(self):
        default = None
        for n, raw in enumerate(self.file.read_text().splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                if line.startswith("# title:"):
                    self.title = line.split(":", 1)[1].strip()
                continue
            if line.startswith("@actor"):
                parts = shlex.split(line)[1:]
                name = parts[0]
                options = dict(p.split("=", 1) if "=" in p else (p, "1") for p in parts[1:])
                self.actors[name] = Actor(name, options, self)
                default = default or name
                if "later" not in options:
                    self.actors[name].start()
                    self.record(n, line, True)
                continue
            actor = self.actors[default] if default else None
            found = re.match(r"^([A-Z][A-Za-z0-9]*):\s+(.*)$", line)
            if found and found.group(1) in self.actors:
                actor, line = self.actors[found.group(1)], found.group(2)
            verb, _, rest = line.partition(" ")
            rest = self.fill(rest.strip())
            if actor is None:
                raise Failure(f"line {n}: no @actor before the first step")
            self.step(n, raw.strip(), actor, verb, rest)

    def step(self, n, shown, actor, verb, rest):
        if verb in TOUR_STEPS:
            actor.send([f"{verb} {rest}".strip()])
            self.record(n, shown, True)
        elif verb == "start":
            actor.start()
            self.record(n, shown, True)
        elif verb == "stop":
            actor.stop()
            self.record(n, shown, True)
        elif verb == "note":
            self.record(n, shown, True)
        elif verb in ("when", "unless"):
            # when "TEXT" STEP: the step only when the text is on the screen (`unless`:
            # only when it is not). For a dialog that comes in some states only.
            found = re.match(r'^"([^"]*)"\s+(.+)$', rest) or re.match(r"^(\S+)\s+(.+)$", rest)
            if not found:
                raise Failure(f"line {n}: want {verb} \"TEXT\" STEP")
            there = bool(find_text(self.look(actor), found.group(1)))
            if there == (verb == "when"):
                inner_verb, _, inner_rest = found.group(2).partition(" ")
                self.step(n, shown, actor, inner_verb, inner_rest.strip())
            else:
                self.record(n, shown, True, "skipped: the text is "
                            + ("not " if verb == "when" else "") + "on the screen")
        elif verb == "pass":
            # pass [PASSPHRASE]: answer the owner check when it shows (on Linux: the
            # passphrase of the vault, then Return).
            if owner_check_on(self.look(actor)):
                actor.send([f"type {rest or PASS}", "key enter"])
                self.record(n, shown, True, "the check was there")
            else:
                self.record(n, shown, True, "no check on the screen")
        elif verb == "shot":
            self.look(actor, rest or "view")
            self.record(n, shown, True)
        elif verb == "side":
            # side LABEL: the other windows of the app (the small question window).
            self.look(actor, rest or "side", side=True)
            self.record(n, shown, True)
        elif verb == "hover":
            # hover LABEL: an image with the pointer where the last step left it (a tooltip).
            self.look(actor, rest or "hover", rest=False)
            self.record(n, shown, True)
        elif verb == "xclick":
            x, y = (int(v) for v in rest.split()[:2])
            actor.xclick(x, y)
            self.record(n, shown, True)
        elif verb in ("xhide", "xshow"):
            # The main window off the screen (unmapped), and back: what the app does
            # for a request while its window is hidden.
            subprocess.run(["xdotool", "windowunmap" if verb == "xhide" else "windowmap", actor.main],
                           env=actor.xenv(), capture_output=True)
            time.sleep(1.0)
            if verb == "xshow":
                subprocess.run(["xdotool", "windowmove", actor.main, "0", "0"], env=actor.xenv(), capture_output=True)
                subprocess.run(["xdotool", "windowfocus", actor.main], env=actor.xenv(), capture_output=True)
                time.sleep(1.0)
            self.record(n, shown, True)
        elif verb in ("xtype", "xkey"):
            done = actor.xtype(text=rest) if verb == "xtype" else actor.xtype(key=rest)
            self.record(n, shown, done, "" if done else "no other window")
        elif verb == "ls":
            # ls PATH: the names in a folder, in the log.
            try:
                names = sorted(os.listdir(rest))
            except OSError as error:
                names = [f"({error.strerror})"]
            self.record(n, shown, True, " ".join(names)[:300])
        elif verb == "print":
            # print NAME: the value of a variable in the log (synthetic values only).
            self.record(n, shown, True, self.vars.get(rest, "(not set)")[:160])
        elif verb in ("tap", "expect", "absent", "await"):
            args = shlex.split(rest)
            text = args[0]
            opts = dict(a.split("=", 1) for a in args[1:] if "=" in a and not a.startswith("+"))
            flags = [a for a in args[1:] if "=" not in a]
            if verb == "tap":
                hits = self.find(actor, text, opts, tries=1 if "optional" in flags else 2)
                index = next((int(f[1:]) - 1 for f in flags if re.fullmatch(r"#\d+", f)), 0)
                if "last" in flags and hits:
                    index = len(hits) - 1
                if len(hits) <= index:
                    if "optional" in flags:
                        self.record(n, shown, True, "not on the screen, optional")
                        return
                    self.misses += 1
                    self.look(actor, f"miss-line{n}")
                    self.record(n, shown, False, f"“{text}” is not on the screen ({len(hits)} found)")
                    return
                x, y = hits[index][0], hits[index][1]
                for flag in flags:
                    move = re.fullmatch(r"\+(-?\d+),(-?\d+)", flag)
                    if move:
                        x, y = x + int(move.group(1)), y + int(move.group(2))
                    if flag.startswith("right"):
                        x = hits[index][4] + int(flag[5:] or 40)
                    if flag == "field":
                        # The control of the form row with this label.
                        x = hits[index][2] + FIELD_LABEL_WIDTH + 70
                if "move" in flags:
                    # Only the pointer: for a tooltip, with `hover` after it.
                    actor.send([f"scroll {x:.0f} {y:.0f} 0"])
                    self.record(n, shown, True, f"pointer at {x:.0f},{y:.0f}")
                    return
                actor.send([f"click {x:.0f} {y:.0f}"])
                self.record(n, shown, True, f"at {x:.0f},{y:.0f}" + (f" of {len(hits)}" if len(hits) > 1 else ""))
            elif verb == "await":
                seconds = float(opts.get("timeout", 30))
                began = time.time()
                end = began + seconds
                hits = []
                while time.time() < end and not hits:
                    hits = self.find(actor, text, opts, tries=1)
                    if not hits:
                        time.sleep(1.0)
                if not hits:
                    self.misses += 1
                    self.look(actor, f"miss-line{n}")
                self.record(n, shown, bool(hits), f"there after {time.time() - began:.0f} s" if hits
                            else f"not there after {seconds:.0f} s")
            else:
                hits = self.find(actor, text, opts, tries=2 if verb == "expect" else 1, every=True)
                good = bool(hits) if verb == "expect" else not hits
                self.checks += 1
                if not good:
                    self.failed_checks += 1
                    self.look(actor, f"check-line{n}")
                self.record(n, shown, good, "" if good else
                            ("the text is not on the screen" if verb == "expect" else "the text is on the screen"))
        elif verb == "clip":
            # clip NAME: keep the text that the window copied.
            value = actor.clipboard()
            self.vars[rest] = value
            self.record(n, shown, bool(value), f"{len(value)} characters" if value else "the clipboard is empty")
            if not value:
                self.misses += 1
        elif verb == "read":
            # read NAME REGEX: keep the first match of REGEX in the text of the screen.
            name, _, pattern = rest.partition(" ")
            text = screen_text(self.look(actor))
            found = re.search(pattern, text)
            self.vars[name] = found.group(1 if found and found.groups() else 0) if found else ""
            self.record(n, shown, bool(found), self.vars[name][:40])
        elif verb == "file":
            # file PATH TEXT: write a synthetic file (\n for a new line).
            path, _, text = rest.partition(" ")
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(text.replace("\\n", "\n") + "\n")
            self.record(n, shown, True)
        elif verb == "sleep":
            time.sleep(float(rest))
            self.record(n, shown, True)
        else:
            raise Failure(f"line {n}: unknown step “{verb}”")


# ---------------------------------------------------------------- main


def reachable():
    """What of the internet answers: a public address, or the name of a hosted service.
    Empty when nothing does (the network namespace of run.sh)."""
    import socket
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("140.82.112.3", 443)):
        try:
            socket.create_connection((host, port), timeout=3).close()
            return f"{host}:{port}"
        except OSError:
            pass
    for name in ("apassy-relay.wyderka.cc", "apassy.wyderka.cc", "github.com"):
        try:
            found = socket.getaddrinfo(name, 443)
        except OSError:
            continue
        if any(not info[4][0].startswith("127.") and info[4][0] != "::1" for info in found):
            return f"the name {name} resolves"
    return ""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--flows")
    parser.add_argument("--out")
    parser.add_argument("--logs")
    parser.add_argument("--only", default=os.environ.get("FLOWS_ONLY", ""))
    parser.add_argument("--ocr", nargs="+")
    parser.add_argument("--offline", action="store_true",
                        help="refuse to run when the internet can be reached")
    args = parser.parse_args()
    if args.ocr:
        screen = Screen(Path(args.ocr[0]))
        if len(args.ocr) > 1:
            for hit in find_text(screen, args.ocr[1]):
                print("%.0f,%.0f  box %.0f,%.0f-%.0f,%.0f" % hit)
        else:
            sys.stdout.write(screen_text(screen))
        return 0
    if args.offline:
        reached = reachable()
        if reached:
            sys.exit(f"the internet can be reached ({reached}): the flows run only without it")
        print("offline: no route to the internet, loopback only", flush=True)
    tour = os.environ.get("APASSY_TOUR_BIN", "")
    if not (tour and os.access(tour, os.X_OK)):
        sys.exit("APASSY_TOUR_BIN is not an executable")
    for tool in ("Xvfb", "xdotool", "import", "convert", "tesseract", "xclip"):
        if not shutil.which(tool):
            sys.exit(f"{tool} is missing")
    out, logs = Path(args.out), Path(args.logs)
    out.mkdir(parents=True, exist_ok=True)
    logs.mkdir(parents=True, exist_ok=True)
    only_file = Path(args.flows) / "only.txt"
    only = [name for name in args.only.replace(",", " ").split()]
    if not only and only_file.exists():
        only = [line.strip() for line in only_file.read_text().splitlines()
                if line.strip() and not line.startswith("#")]
    # A short path: the broker socket of a scratch HOME must fit in a socket address.
    short = Path(tempfile.mkdtemp(prefix="at-", dir="/tmp")) / "tour"
    shutil.copy(tour, short)
    summary = []
    for flow_file in sorted(Path(args.flows).glob("*.flow")):
        if only and flow_file.stem not in only:
            continue
        summary.append(Run(flow_file, out, logs, str(short)).run())
    (logs / "flows-status.txt").write_text("\n".join(summary) + "\n")
    print("\n".join(summary))
    # The images are the result: a flow that is not clean does not fail the job.
    return 0 if summary else 1


if __name__ == "__main__":
    sys.exit(main())
