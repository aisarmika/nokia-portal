"""End-to-end check of the Cloud Phone page in a real browser (headless Firefox,
driven over its built-in Marionette protocol; no extra packages).

Starts the portal on 127.0.0.1 with the home-made test ROM, logs in through
the browser, then presses real keys and reads the canvas back.

    .venv/bin/python tests/e2e_cloudphone.py
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from gbrom import build  # noqa: E402

SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
KEYS = {"right": "", "left": "", "up": "", "down": "", "enter": "", "escape": ""}


def totp(secret: str, t: float | None = None) -> str:
    key = base64.b32decode(secret)
    counter = int((t or time.time()) // 30)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port: int, timeout: float = 30) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"port {port} never opened")


class Marionette:
    def __init__(self, port: int):
        self.sock = socket.create_connection(("127.0.0.1", port), 10)
        self.buf = b""
        self.n = 0
        self._read()  # hello

    def _read(self):
        while b":" not in self.buf:
            self.buf += self.sock.recv(65536)
        size, rest = self.buf.split(b":", 1)
        size = int(size)
        while len(rest) < size:
            rest += self.sock.recv(65536)
        self.buf = rest[size:]
        return json.loads(rest[:size])

    def cmd(self, name: str, params: dict | None = None):
        self.n += 1
        data = json.dumps([0, self.n, name, params or {}]).encode()
        self.sock.sendall(str(len(data)).encode() + b":" + data)
        while True:
            msg = self._read()
            if msg[0] == 1 and msg[1] == self.n:
                if msg[2]:
                    raise RuntimeError(f"{name}: {msg[2]}")
                return msg[3]

    def js(self, script: str, *args):
        return self.cmd("WebDriver:ExecuteScript", {"script": script, "args": list(args)})["value"]

    def keys(self, *steps):
        acts = []
        for kind, val in steps:
            if kind == "pause":
                acts.append({"type": "pause", "duration": val})
            else:
                acts.append({"type": kind, "value": KEYS.get(val, val)})
        self.cmd("WebDriver:PerformActions", {"actions": [{"type": "key", "id": "kb", "actions": acts}]})
        self.cmd("WebDriver:ReleaseActions")


CANVAS = """
const c = document.getElementById('s'); const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
let sum = 0, h = 0; for (let i = 0; i < d.length; i += 4) { sum += d[i]; h = (h * 31 + d[i]) | 0; }
return {sum: sum, hash: h, bar: document.getElementById('bar').textContent, url: location.pathname,
        turbo: !document.getElementById('turbo').hidden, name: document.getElementById('name').textContent};
"""


def until(fn, cond, timeout=8.0, what="condition"):
    end, v = time.time() + timeout, None
    while time.time() < end:
        v = fn()
        if cond(v):
            return v
        time.sleep(0.15)
    raise AssertionError(f"timed out waiting for {what}; last={v}")


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="cp-e2e-"))
    (tmp / "data" / "roms").mkdir(parents=True)
    (tmp / "data" / "roms" / "a-first.gb").write_bytes(build())
    (tmp / "data" / "roms" / "test.gb").write_bytes(build())
    port, mport = free_port(), free_port()
    env = {**os.environ, "PORTAL_TOTP_SECRET": SECRET, "PORTAL_DATA_DIR": str(tmp / "data"),
           "PORTAL_FEEDS_FILE": str(tmp / "none.toml"), "PORTAL_EDGE_FILTER": "false",
           "PORTAL_COOKIE_SECURE": "false", "PORTAL_KEV_AUTO_REFRESH": "false",
           "PORTAL_UPLOAD_MIN_FREE_MB": "0", "PORTAL_STACK_FILE": str(tmp / "none.toml")}
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "portal.main:create_app", "--factory", "--host", "127.0.0.1",
         "--port", str(port), "--log-level", "warning"],
        cwd=HERE.parent, env=env)
    prof = tmp / "profile"
    prof.mkdir()
    (prof / "user.js").write_text(
        f'user_pref("marionette.port", {mport});\n'
        'user_pref("browser.shell.checkDefaultBrowser", false);\n'
        'user_pref("datareporting.policy.dataSubmissionEnabled", false);\n'
        'user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);\n')
    fox = subprocess.Popen(["firefox", "--headless", "--marionette", "--no-remote", "--profile", str(prof)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ok = False
    try:
        wait_port(port)
        wait_port(mport, 60)
        m = Marionette(mport)
        m.cmd("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {"acceptInsecureCerts": True}}})
        m.cmd("WebDriver:SetWindowRect", {"width": 240, "height": 320})
        base = f"http://127.0.0.1:{port}"

        m.cmd("WebDriver:Navigate", {"url": base + "/cp/"})
        assert "/login" in m.js("return location.href;"), "not sent to login"
        m.js("document.querySelector('input[name=code]').value = arguments[0];"
             "document.querySelector('form').submit();", totp(SECRET))
        until(lambda: m.js("return location.pathname;"), lambda p: p == "/cp/", what="redirect to /cp/")
        print("1. login through the browser lands on /cp/")

        menu = "return [...document.querySelectorAll('#menu li')].map(li => li.className + ':' + li.textContent);"
        assert m.js(menu) == ["on:a-first", ":test", ":♪ Music test"], m.js(menu)
        m.keys(("keyDown", "down"), ("keyUp", "down"))
        assert m.js(menu) == [":a-first", "on:test", ":♪ Music test"], m.js(menu)
        m.keys(("keyDown", "enter"), ("keyUp", "enter"))
        st = until(lambda: m.js(CANVAS), lambda v: v["sum"] > 0 and v["bar"] == "", 15, "first frame")
        assert m.js("return document.getElementById('pick').hidden;") is True
        print("2. game list: ▼ moves, OK starts the chosen game; first frame painted")

        before = st["hash"]
        m.keys(("keyDown", "right"), ("pause", 400), ("keyUp", "right"))
        st = until(lambda: m.js(CANVAS), lambda v: v["hash"] != before, what="scroll after holding right")
        time.sleep(0.4)
        held = m.js(CANVAS)
        print("3. holding → scrolls the picture (frames streamed live)")

        m.keys(("keyDown", "enter"), ("keyUp", "enter"))
        st = until(lambda: m.js(CANVAS), lambda v: v["sum"] * 3 < held["sum"], what="A inverts colours (mostly black)")
        print("4. OK (A) inverts the colours")

        m.js("history.back();")  # Cloud Phone's right soft key = history.back()
        st = until(lambda: m.js(CANVAS), lambda v: v["sum"] * 2 > held["sum"], what="B restores colours (mostly white)")
        assert st["url"] == "/cp/", "back key left the game page"
        print("5. right soft key (back) acts as B and stays in the game")

        m.keys(("keyDown", "0"), ("keyUp", "0"))
        until(lambda: m.js(CANVAS), lambda v: v["turbo"], what="2x speed on")
        m.keys(("keyDown", "0"), ("keyUp", "0"))
        until(lambda: m.js(CANVAS), lambda v: not v["turbo"], what="2x speed off")
        print("6. 0 toggles 2× speed")

        a = m.js(CANVAS)["hash"]
        m.keys(("keyDown", "2"), ("keyUp", "2"))  # keypad 2 = up
        until(lambda: m.js(CANVAS), lambda v: v["hash"] != a, what="keypad 2 moves")
        print("7. keypad digits work as the D-pad")
        # A phone that never sends keyup: fresh page, synthetic keydowns only.
        m.cmd("WebDriver:Navigate", {"url": base + "/cp/"})
        kd = "document.dispatchEvent(new KeyboardEvent('keydown', {key: arguments[0], repeat: arguments[1], bubbles: true}));"
        m.js(kd, "ArrowDown", False)
        m.js(kd, "Enter", False)
        st = until(lambda: m.js(CANVAS), lambda v: v["sum"] > 0 and v["bar"] == "", 15, "frame after reload")
        time.sleep(0.5)
        a = m.js(CANVAS)["hash"]
        m.js(kd, "ArrowLeft", False)  # no keyup ever
        time.sleep(1.2)
        b = m.js(CANVAS)["hash"]
        time.sleep(0.8)
        c = m.js(CANVAS)["hash"]
        assert b != a and c == b, (a, b, c)
        print("8. no keyup from the phone: a tap moves, then the button is released by itself")
        m.js(kd, "ArrowUp", False)
        seen = set()
        for i in range(16):  # key repeat while held, every 100 ms for 1.6 s
            time.sleep(0.1)
            m.js(kd, "ArrowUp", True)
            if i >= 6:
                seen.add(m.js(CANVAS)["hash"])
        assert len(seen) >= 3, "holding (key repeat) should keep it moving"
        print("9. no keyup, key repeat while held: keeps moving")
        assert m.js(CANVAS)["name"] == "test", m.js(CANVAS)["name"]
        bottom = m.js("return Math.max(document.getElementById('hint').getBoundingClientRect().bottom,"
                      " document.getElementById('keys').getBoundingClientRect().bottom);")
        assert bottom <= 320, f"page is {bottom}px tall, the phone shows 320"
        print(f"10. screen + key guide fit the 240x320 display ({bottom:.0f}px)")
        shot = os.environ.get("E2E_SCREENSHOT")
        if shot:  # what the phone would show (240x320)
            m.cmd("WebDriver:SetWindowRect", {"width": 520, "height": 700})
            m.js(kd, "0", False)  # show the 2x badge in the picture
            time.sleep(0.5)
            png = m.cmd("WebDriver:TakeScreenshot", {"full": False})["value"]
            Path(shot).write_bytes(base64.b64decode(png))
        ok = True
    finally:
        try:
            m.cmd("Marionette:Quit")  # type: ignore[possibly-undefined]
        except Exception:
            pass
        for p in (fox, server):
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(tmp, ignore_errors=True)
    print("E2E PASSED" if ok else "E2E FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
