"""Game Boy on the Pi, played from the phone one keypress at a time.

Opera Mini cannot run scripts or keep a stream open, so the emulator (PyBoy)
runs here and the phone only ever sees a still picture of the screen. Each
press: hold the button for a moment, let the game run a little, snapshot.

ROMs are whatever you copy into data/roms yourself. Per game we keep
data/gb/<name>.state (exact position, saved after a 5 s pause) and
data/gb/<name>.ram (the cartridge's battery save, written by in-game SAVE).
"""

from __future__ import annotations

import asyncio
import io
import logging
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger("portal.gameboy")

ROM_EXT = (".gb", ".gbc")
# phone key -> PyBoy button
KEYS = {"2": "up", "4": "left", "6": "right", "8": "down", "5": "a", "1": "b", "3": "start", "7": "select"}
DPAD = {"up", "down", "left", "right"}
HOLD_DPAD = 18  # frames: about one tile of walking
HOLD_BTN = 6
SETTLE = 30  # frames to let the game react after the release (~0.5 s)
WAIT = 60  # '0': run 1 s without pressing anything
MAX_KEYS = 20  # per submit: e.g. "6666" walks 4 tiles
SAVE_AFTER = 5  # s without a press before the position is saved
BOOT = 400  # frames: boot logo (~4 s) on a fresh power-on
SCALE = 1.5  # 160x144 -> 240x216, the phone's full width


def pyboy_available() -> bool:
    try:
        import pyboy  # noqa: F401
    except Exception:
        return False
    return True


@dataclass
class Game:
    name: str
    emu: Any
    nonce: str = field(default_factory=lambda: secrets.token_urlsafe(6))
    last: str = ""  # last key sequence, refilled into the box
    presses: int = 0
    frame: bytes = b""
    used: float = field(default_factory=time.monotonic)
    dirty: bool = False  # moved since the last state save


class GameBoy:
    def __init__(self, rom_dir: Path, state_dir: Path, idle_s: int = 1800):
        self.rom_dir = rom_dir
        self.state_dir = state_dir
        self.idle_s = idle_s
        self.game: Game | None = None
        self.lock = asyncio.Lock()
        self.available = pyboy_available()

    # ---- ROM files -------------------------------------------------------
    def roms(self) -> list[str]:
        if not self.rom_dir.is_dir():
            return []
        return sorted(p.name for p in self.rom_dir.iterdir() if p.is_file() and p.suffix.lower() in ROM_EXT)

    @property
    def configured(self) -> bool:
        return self.available and bool(self.roms())

    def _rom(self, name: str) -> Path | None:
        return self.rom_dir / name if name in self.roms() else None  # whitelist: no path tricks

    def _paths(self, name: str) -> tuple[Path, Path]:
        stem = Path(name).stem
        return self.state_dir / f"{stem}.state", self.state_dir / f"{stem}.ram"

    # ---- emulator (blocking; always called in a worker thread under lock) --
    def _open(self, name: str) -> Game:
        from pyboy import PyBoy

        rom = self._rom(name)
        if rom is None:
            raise FileNotFoundError(name)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        state, ram = self._paths(name)
        # Always hand PyBoy a ram_file so it never reads/writes next to the ROM.
        ram_in = io.BytesIO(ram.read_bytes()) if ram.exists() else None
        emu = PyBoy(str(rom), window="null", sound_emulated=False, log_level="ERROR", ram_file=ram_in)
        emu.set_emulation_speed(0)
        loaded = False
        if state.exists():
            try:
                with open(state, "rb") as f:
                    emu.load_state(f)
                loaded = True
            except Exception:
                log.exception("could not load %s, starting fresh", state.name)
        game = Game(name, emu)
        # Fresh power-on: skip past the boot logo so the first screen is the game.
        self._step(game, None, 0, 0 if loaded else BOOT)
        emu.tick(1, True)
        game.frame = _png(emu.screen.image)
        return game

    def _close(self) -> None:
        g, self.game = self.game, None
        if g is None:
            return
        state, ram = self._paths(g.name)
        try:
            self._save(g)
        finally:
            # Battery save (what in-game SAVE wrote) only comes out on stop.
            buf = io.BytesIO()
            g.emu.stop(save=True, ram_file=buf)
            if buf.getvalue():
                _atomic(ram, buf.getvalue())

    def _save(self, g: Game) -> None:
        # The state snapshot includes cartridge RAM, so nothing is lost between stops.
        buf = io.BytesIO()
        g.emu.save_state(buf)
        _atomic(self._paths(g.name)[0], buf.getvalue())

    def _step(self, g: Game, button: str | None, hold: int, settle: int) -> None:
        emu = g.emu
        if button:
            emu.button_press(button)
            emu.tick(hold, False)
            emu.button_release(button)
        if settle:
            emu.tick(settle, False)

    def _ensure(self, name: str) -> Game:
        """The loaded game, switching (and saving the old one) if needed."""
        if self.game is not None and self.game.name != name:
            self._close()
        if self.game is None:
            self.game = self._open(name)
        return self.game

    def _refresh_frame(self) -> None:
        """Re-snapshot the picture for the Opera page (after live play moved on)."""
        if self.game is not None:
            self.game.frame = _png(self.game.emu.screen.image)

    def _press(self, name: str, keys: str) -> None:
        g = self._ensure(name)
        for key in keys:
            if key == "0":
                self._step(g, None, 0, WAIT)
            else:
                button = KEYS[key]
                self._step(g, button, HOLD_DPAD if button in DPAD else HOLD_BTN, SETTLE)
        if keys:
            g.last = keys
            g.presses += 1
        g.emu.tick(1, True)
        g.frame = _png(g.emu.screen.image)
        if keys:
            g.dirty = True  # saved once you pause (saving takes ~0.5 s on the Pi)

    # ---- async API for the router ----------------------------------------
    async def play(self, name: str, keys: str = "", nonce: str = "") -> Game:
        """Show the game; first run `keys` (digits 0-8) if `nonce` is the current
        one. A stale nonce (Opera re-sending an old request) only shows the screen."""
        keys = clean_keys(keys)
        async with self.lock:
            g = self.game
            fresh = g is None or g.name != name
            act = keys if (not fresh and g.nonce == nonce) else ""
            if fresh or act:
                await asyncio.to_thread(self._press, name, act)
            g = self.game
            assert g is not None
            if act:
                g.nonce = secrets.token_urlsafe(6)
            g.used = time.monotonic()
            return g

    def frame(self, name: str) -> bytes | None:
        g = self.game
        return g.frame if g is not None and g.name == name and g.frame else None

    async def idle_check(self) -> None:
        async with self.lock:
            g = self.game
            if g is None:
                return
            idle = time.monotonic() - g.used
            if idle > self.idle_s:
                log.info("game idle, unloading %s", g.name)
                await asyncio.to_thread(self._close)
            elif g.dirty and idle >= SAVE_AFTER:
                await asyncio.to_thread(self._save, g)
                g.dirty = False

    async def reaper(self) -> None:
        while True:
            await asyncio.sleep(SAVE_AFTER)
            try:
                await self.idle_check()
            except Exception:  # pragma: no cover
                log.exception("idle check failed")

    def shutdown(self) -> None:
        try:
            self._close()
        except Exception:  # pragma: no cover
            log.exception("game shutdown failed")


def clean_keys(s: str) -> str:
    """Keep only playable digits; tolerate spaces/punctuation the phone adds."""
    return "".join(c for c in s if c == "0" or c in KEYS)[:MAX_KEYS]


def _png(img) -> bytes:
    from PIL import Image

    w, h = img.size
    img = img.convert("RGB").resize((int(w * SCALE), int(h * SCALE)), Image.NEAREST)
    img = img.quantize(colors=16, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
    out = io.BytesIO()
    img.save(out, "PNG")
    return out.getvalue()


def _atomic(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)
