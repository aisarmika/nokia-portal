"""THROWAWAY spike: can Cloud Phone play music from the Pi, and does it keep
playing with the screen off or after leaving the widget?  Delete this file,
its template/JS and the menu entry once the real player exists.

/cp/music-test          page (OK play/pause, up/down volume, 1 live, 2 file)
/cp/music-test/live.mp3 endless live MP3 made by ffmpeg in real time (like Spotify will be)
/cp/music-test/file.mp3 a finished 3-minute MP3 (make it once with make_file())
/cp/music-test/ev       the page reports what happened (logged as portal.musictest)
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse, Response, StreamingResponse

from ..templating import render

router = APIRouter(prefix="/cp/music-test")
log = logging.getLogger("portal.musictest")
JS = (Path(__file__).resolve().parent.parent / "static" / "cp_music_test.js").read_bytes()
EV_OK = re.compile(r"[^A-Za-z0-9 .:=_-]")
MAX_LIVE_S = 1800

# A gentle arpeggio (C, F, G, C chords; 4 notes a second) so the test is easy to listen to.
_PAT = [1, 1.25992, 1.49831, 2, 2.51984, 2, 1.49831, 1.25992]
_CHORD = [1, 1.33484, 1.49831, 1]


def _pick(idx: str, vals: list[float]) -> str:
    expr = str(vals[-1])
    for i in range(len(vals) - 2, -1, -1):
        expr = f"if(eq({idx},{i}),{vals[i]},{expr})"
    return expr


_F = f"261.63*{_pick('mod(floor(t*4),8)', _PAT)}*{_pick('mod(floor(t/2),4)', _CHORD)}"
_B = f"130.81*{_pick('mod(floor(t/2),4)', _CHORD)}"
EXPR = f"0.3*exp(-10*mod(t,0.25))*sin(2*PI*{_F}*t)+0.08*sin(2*PI*{_B}*t)"


def ffmpeg_args(seconds: int, realtime: bool) -> list[str]:
    return (["ffmpeg", "-hide_banner", "-loglevel", "error", "-nostdin"]
            + (["-re"] if realtime else [])
            + ["-f", "lavfi", "-i", f"aevalsrc=exprs='{EXPR}':s=22050:c=mono", "-t", str(seconds),
               "-c:a", "libmp3lame", "-b:a", "64k"]
            + (["-flush_packets", "1"] if realtime else [])  # send each frame now, not in 32 KB lumps
            + ["-f", "mp3"])


def make_file(out: str) -> None:
    """Run once on the Pi: docker compose exec app python -c
    "from portal.routers.musictest import make_file; make_file('/data/musictest/tone.mp3')" """
    import subprocess
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(ffmpeg_args(180, False) + ["-y", out], check=True)


CSP = ("default-src 'none'; script-src 'self'; connect-src 'self'; media-src 'self'; "
       "style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


_live: asyncio.subprocess.Process | None = None


@router.get("")
async def page(request: Request):
    resp = render(request, "cp_music_test.html", title="Music test")
    resp.headers["content-security-policy"] = CSP
    return resp


@router.get("/app.js")
async def script():
    return Response(JS, media_type="text/javascript; charset=utf-8")


@router.get("/ev")
async def event(e: str = "", t: str = "", v: str = ""):
    log.info("phone: %s (at %ss, screen %s)", EV_OK.sub("", e)[:80], EV_OK.sub("", t)[:8], EV_OK.sub("", v)[:10])
    return Response(status_code=204)


@router.get("/file.mp3")
async def file(request: Request):
    f = request.app.state.settings.data_dir / "musictest" / "tone.mp3"
    if not f.is_file():
        return Response("not made yet", status_code=404)
    log.info("file requested (range %s)", EV_OK.sub("", request.headers.get("range", "none"))[:40])
    return FileResponse(f, media_type="audio/mpeg")


@router.get("/live.mp3")
async def live():
    global _live
    if _live and _live.returncode is None:  # one stream at a time: the newest wins
        _live.kill()
    proc = await asyncio.create_subprocess_exec(
        *ffmpeg_args(MAX_LIVE_S, True), "pipe:1",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    _live = proc

    async def body():
        start, sent = time.monotonic(), 0
        log.info("live stream started")
        try:
            while chunk := await proc.stdout.read(4096):
                sent += len(chunk)
                yield chunk
        finally:
            if proc.returncode is None:
                proc.kill()
            log.info("live stream ended after %ds, %d KB sent", time.monotonic() - start, sent // 1024)

    return StreamingResponse(body(), media_type="audio/mpeg", headers={"cache-control": "no-store"})
