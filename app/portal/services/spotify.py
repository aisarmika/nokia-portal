"""Spotify controller (Web API via spotipy) for the headless librespot device.

Audio path: librespot (Spotify Connect device) -> ffmpeg -> Icecast -> this app
(/spotify/stream.mp3, single-claim link) -> the phone's native player.
Control path: this module tells Spotify to play on the librespot device.
Requires Spotify Premium. Authorise once with `python -m portal.cli spotify-login`.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from starlette.concurrency import run_in_threadpool

from ..config import Settings

log = logging.getLogger("portal.spotify")

SCOPE = "user-read-playback-state user-modify-playback-state user-read-currently-playing"


class NotConfigured(Exception):
    pass


@dataclass
class Item:
    uri: str
    name: str
    sub: str


@dataclass
class NowPlaying:
    playing: bool
    track: str
    artist: str
    device: str


class SpotifyService:
    def __init__(self, settings: Settings):
        self.s = settings
        self.token_path = settings.data_dir / "spotify" / "token.json"
        self._sp = None

    @property
    def configured(self) -> bool:
        return bool(self.s.spotify_client_id and self.s.spotify_client_secret)

    def oauth(self):
        from spotipy.cache_handler import CacheFileHandler
        from spotipy.oauth2 import SpotifyOAuth

        self.token_path.parent.mkdir(parents=True, exist_ok=True)
        return SpotifyOAuth(
            client_id=self.s.spotify_client_id,
            client_secret=self.s.spotify_client_secret,
            redirect_uri=self.s.spotify_redirect_uri,
            scope=SCOPE,
            cache_handler=CacheFileHandler(cache_path=str(self.token_path)),
            open_browser=False,
        )

    @property
    def authorised(self) -> bool:
        return self.configured and self.token_path.is_file()

    def _client(self):
        if not self.authorised:
            raise NotConfigured()
        if self._sp is None:
            import spotipy

            self._sp = spotipy.Spotify(auth_manager=self.oauth(), requests_timeout=10, retries=1)
        return self._sp

    def _device_id(self, sp) -> str | None:
        for d in sp.devices().get("devices", []):
            if d.get("name") == self.s.spotify_device_name:
                return d["id"]
        return None

    # --- sync implementations (run in threadpool) ---------------------------------
    def _now(self) -> NowPlaying | None:
        cur = self._client().current_playback()
        if not cur or not cur.get("item"):
            return None
        it = cur["item"]
        return NowPlaying(
            playing=bool(cur.get("is_playing")),
            track=it.get("name", "?"),
            artist=", ".join(a["name"] for a in it.get("artists", [])) or it.get("show", {}).get("name", ""),
            device=(cur.get("device") or {}).get("name", ""),
        )

    def _search(self, q: str, kind: str) -> list[Item]:
        res = self._client().search(q=q, type=kind, limit=8, market="from_token")
        items = (res.get(f"{kind}s") or {}).get("items") or []
        out = []
        for it in items:
            if not it:
                continue
            if kind == "track":
                sub = ", ".join(a["name"] for a in it.get("artists", []))
            elif kind == "playlist":
                sub = (it.get("owner") or {}).get("display_name", "")
            else:
                sub = ", ".join(a["name"] for a in it.get("artists", []))
            out.append(Item(it["uri"], it.get("name", "?")[:80], sub[:40]))
        return out

    def _play(self, uri: str) -> None:
        sp = self._client()
        dev = self._device_id(sp)
        if dev is None:
            raise LookupError(f"device '{self.s.spotify_device_name}' offline; is librespot running?")
        if uri.startswith("spotify:track:"):
            sp.start_playback(device_id=dev, uris=[uri])
        else:
            sp.start_playback(device_id=dev, context_uri=uri)

    def _cmd(self, cmd: str) -> None:
        sp = self._client()
        dev = self._device_id(sp)
        {
            "pause": lambda: sp.pause_playback(device_id=dev),
            "resume": lambda: sp.start_playback(device_id=dev),
            "next": lambda: sp.next_track(device_id=dev),
            "prev": lambda: sp.previous_track(device_id=dev),
            "here": lambda: sp.transfer_playback(dev, force_play=True),
        }[cmd]()

    # --- async API ------------------------------------------------------------------
    async def now(self):
        return await run_in_threadpool(self._now)

    async def search(self, q: str, kind: str):
        return await run_in_threadpool(self._search, q, kind)

    async def play(self, uri: str):
        return await run_in_threadpool(self._play, uri)

    async def cmd(self, cmd: str):
        return await run_in_threadpool(self._cmd, cmd)
