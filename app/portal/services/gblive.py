"""Live Game Boy for the Cloud Phone widget.

Cloud Phone runs a real browser in CloudMosa's cloud and sends the phone's key
presses to it as keydown/keyup, so here the game runs on the Pi in real time
and the screen is streamed over a WebSocket: up to 20 frames/s, and only when
the picture changed. One live player at a time; a new one takes over.

Wire format, Pi -> phone (binary):
    b"F" | colours-1 | width u16 | height u16 | palette (3 x colours) | zlib(indices)
    b"R" | ... same header ...                                      | indices
  (R = raw, for a browser without DecompressionStream; ?raw=1)
Pi -> phone (text): "G" running, "P" paused after idle, "T1"/"T0" 2x speed
    on/off, "X" taken over by another screen, "E" the game stopped (error).
Phone -> Pi (text): "d<button>" / "u<button>" key down / up, "T" toggle
    2x speed, "R" resume. Buttons: up down left right a b start select.
"""

from __future__ import annotations

import asyncio
import logging
import struct
import time
import zlib
from collections import deque
from typing import Any, Callable

log = logging.getLogger("portal.gblive")

BUTTONS = frozenset({"up", "down", "left", "right", "a", "b", "start", "select"})
FPS = 60  # Game Boy frames per second (59.7 really)
SLOT = 3  # frames per step: 20 steps (and at most 20 pictures) per second
MIN_HOLD = 4  # frames: even the quickest tap is held long enough for the game to see it
MAX_MSGS_PER_S = 60  # key-repeat on a held key is ~30/s; more than this is not a phone
SESSION_CHECK_S = 5  # re-check that the login session still exists (End/PANIC)


def encode_frame(rgba: Any, compress: bool = True) -> bytes:
    """Palette-index a screen (Game Boy: 4 shades, Color: at most ~60 colours)."""
    import numpy as np

    a = np.asarray(rgba)[:, :, :3].astype(np.uint32)
    h, w = a.shape[:2]
    packed = ((a[..., 0] << 16) | (a[..., 1] << 8) | a[..., 2]).ravel()
    pal, idx = np.unique(packed, return_inverse=True)
    if len(pal) > 256:  # cannot happen on Game Boy hardware; stay safe anyway
        pal, idx = np.unique(packed & 0xE0E0C0, return_inverse=True)
    rgb = np.stack([(pal >> 16) & 255, (pal >> 8) & 255, pal & 255], axis=1).astype(np.uint8)
    body = idx.reshape(-1).astype(np.uint8).tobytes()
    head = struct.pack(">cBHH", b"F" if compress else b"R", len(pal) - 1, w, h)
    return head + rgb.tobytes() + (zlib.compress(body, 1) if compress else body)


def decode_frame(data: bytes) -> tuple[int, int, bytes, bytes]:
    """(width, height, palette, indices): the inverse, for tests and tools."""
    kind, n, w, h = struct.unpack(">cBHH", data[:6])
    n += 1
    pal, body = data[6 : 6 + 3 * n], data[6 + 3 * n :]
    return w, h, pal, zlib.decompress(body) if kind == b"F" else body


class Pad:
    """Buttons as the phone holds them. Events come from the event loop and
    are applied in the emulator thread (deque append/popleft are thread-safe)."""

    def __init__(self) -> None:
        self.events: deque[tuple[str, str]] = deque()
        self.held: dict[str, list] = {}  # button -> [frames held, release asked]
        self.game: Any = None

    def push(self, kind: str, button: str) -> None:
        self.events.append((kind, button))

    def step(self, game: Any, frames: int) -> bool:
        """Apply queued key events, run `frames` frames. True if keys changed."""
        emu = game.emu
        if game is not self.game:  # (re)loaded game: nothing is pressed on it
            self.held.clear()
            self.game = game
        changed = bool(self.events)
        while self.events:
            kind, b = self.events.popleft()
            if kind == "d":
                if b in self.held:
                    self.held[b][1] = False  # pressed again before the release landed
                else:
                    emu.button_press(b)
                    self.held[b] = [0, False]
            elif b in self.held:
                self.held[b][1] = True
        if frames > 1:
            emu.tick(frames - 1, False)
        emu.tick(1, True)
        for b, st in list(self.held.items()):
            st[0] += frames
            if st[1] and st[0] >= MIN_HOLD:
                emu.button_release(b)
                del self.held[b]
        return changed

    def release_all(self, game: Any) -> None:
        if game is self.game and game is not None:
            for b in self.held:
                game.emu.button_release(b)
        self.held.clear()
        self.events.clear()


class LiveSession:
    def __init__(self, hub: "LiveHub", ws: Any, rom: str, raw: bool, alive: Callable[[], bool]):
        self.hub, self.ws, self.rom, self.raw, self.alive = hub, ws, rom, raw, alive
        self.pad = Pad()
        self.turbo = False
        self.paused = False
        self.stopped = asyncio.Event()
        self.wake = asyncio.Event()
        self.ready = asyncio.Event()  # something to send
        self.latest: bytes | None = None
        self.last_frame: bytes | None = None
        self.texts: deque[str] = deque()
        self.last_input = time.monotonic()

    def say(self, msg: str) -> None:
        self.texts.append(msg)
        self.ready.set()

    # ---- emulator thread (always under gb.lock) ---------------------------
    def _step(self, frames: int) -> bytes:
        gb = self.hub.gb
        g = gb._ensure(self.rom)
        if self.pad.step(g, frames):
            g.used = time.monotonic()
            g.dirty = True
        return encode_frame(g.emu.screen.ndarray, compress=not self.raw)

    def _rest(self, save: bool) -> None:
        gb = self.hub.gb
        g = gb.game
        if g is None or g.name != self.rom:
            return
        self.pad.release_all(g)
        if save and g.dirty:
            gb._save(g)
            g.dirty = False
        gb._refresh_frame()  # the Opera page shows where live play left off

    # ---- event loop -----------------------------------------------------
    async def run(self) -> None:
        tasks = [asyncio.create_task(self._receiver()), asyncio.create_task(self._sender())]
        self.say("G")
        try:
            await self._loop()
        except Exception:
            log.exception("live game stopped")
            self.say("E")
            await asyncio.sleep(0.2)  # let the sender deliver it
        finally:
            self.stopped.set()
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            async with self.hub.gb.lock:
                await asyncio.to_thread(self._rest, False)
            try:
                await self.ws.close(1000)
            except Exception:
                pass

    async def stop(self, msg: str = "") -> None:
        if msg:
            self.say(msg)
            await asyncio.sleep(0.2)
        self.stopped.set()
        self.wake.set()

    async def _loop(self) -> None:
        gb = self.hub.gb
        loop = asyncio.get_running_loop()
        period = SLOT / FPS
        nxt = loop.time()
        checked = time.monotonic()
        while not self.stopped.is_set():
            now = time.monotonic()
            if now - checked >= SESSION_CHECK_S:
                checked = now
                if not self.alive():
                    log.info("live game: login session ended, closing")
                    return
            if self.paused:
                try:
                    await asyncio.wait_for(self.wake.wait(), SESSION_CHECK_S)
                except asyncio.TimeoutError:
                    pass
                self.wake.clear()
                nxt = loop.time()
                continue
            if now - self.last_input > self.hub.idle_pause_s:
                self.paused = True
                async with gb.lock:
                    await asyncio.to_thread(self._rest, True)
                self.say("P")
                continue
            frames = SLOT * (2 if self.turbo else 1)
            async with gb.lock:
                frame = await asyncio.to_thread(self._step, frames)
            if frame != self.last_frame:
                self.last_frame = self.latest = frame
                self.ready.set()
            nxt += period
            delay = nxt - loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
            else:
                nxt = loop.time()  # the Pi fell behind: carry on, do not try to catch up

    async def _sender(self) -> None:
        try:
            while not self.stopped.is_set():
                await self.ready.wait()
                self.ready.clear()
                while self.texts:
                    await self.ws.send_text(self.texts.popleft())
                data, self.latest = self.latest, None
                if data is not None:
                    await self.ws.send_bytes(data)
        except Exception:
            self.stopped.set()
            self.wake.set()

    async def _receiver(self) -> None:
        window, count = time.monotonic(), 0
        try:
            while not self.stopped.is_set():
                msg = await self.ws.receive()
                if msg.get("type") == "websocket.disconnect":
                    break
                text = msg.get("text")
                if not isinstance(text, str):
                    continue
                now = time.monotonic()
                if now - window >= 1:
                    window, count = now, 0
                count += 1
                if count > MAX_MSGS_PER_S:
                    log.warning("live game: too many messages, closing")
                    break
                self.handle(text[:16], now)
        except Exception:
            pass
        finally:
            self.stopped.set()
            self.wake.set()

    def handle(self, text: str, now: float) -> None:
        if self.paused:
            if text == "R" or text[:1] == "d":  # any key wakes it; that key is not played
                self.paused = False
                self.last_input = now
                self.say("G")
                self.wake.set()
            return
        if text == "T":
            self.turbo = not self.turbo
            self.last_input = now
            self.say("T1" if self.turbo else "T0")
        elif text[:1] in ("d", "u") and text[1:] in BUTTONS:
            self.pad.push(text[0], text[1:])
            self.last_input = now


class LiveHub:
    def __init__(self, gb: Any, idle_pause_s: int = 120):
        self.gb = gb
        self.idle_pause_s = idle_pause_s
        self.current: LiveSession | None = None

    async def run(self, ws: Any, rom: str, raw: bool = False, alive: Callable[[], bool] = lambda: True) -> None:
        old = self.current
        if old is not None:
            await old.stop("X")
        s = LiveSession(self, ws, rom, raw, alive)
        self.current = s
        try:
            await s.run()
        finally:
            if self.current is s:
                self.current = None

    async def shutdown(self) -> int:
        s = self.current
        if s is None:
            return 0
        await s.stop("X")
        return 1
