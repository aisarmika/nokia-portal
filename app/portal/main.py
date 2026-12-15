"""App factory. Run with: uvicorn --factory portal.main:create_app"""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import PlainTextResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .config import Settings
from .routers import auth, chat, cloudphone, files, gameboy, home, maps, musictest, news, security, spotify, threads, upload, vulns
from .security.middleware import SecurityMiddleware
from .security.edge import Edge
from .security.recovery import RecoveryCodes
from .security.sessions import LoginGuard, MediaTokens, SessionStore, WsTickets
from .security.totp import TOTP
from .services.gameboy import GameBoy
from .services.gblive import LiveHub
from .services.health import HealthService
from .services.http import Http
from .services.maps import MapsService
from .services.media import LiveStreams
from .services.messaging import build_providers
from .services.news import NewsService
from .services.seclog import SecLog
from .services.spotify import SpotifyService
from .services.threads import ThreadsService
from .services.tophone import ToPhone
from .services.uploads import UploadStore
from .services.vulns import VulnService
from .templating import error_page, set_tz

log = logging.getLogger("portal")


def _logging() -> None:
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # Telethon/httpx log full URLs (tokens in query strings) at INFO.
    for noisy in ("httpx", "telethon"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    # uvicorn logs each WebSocket as '"WebSocket /path?query"': drop the query
    # (it carries the one-time ticket).
    logging.getLogger("uvicorn.error").addFilter(_NoQuery())


class _NoQuery(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(
                a.split("?", 1)[0] if isinstance(a, str) and a.startswith("/") and "?" in a else a
                for a in record.args
            )
        return True


@asynccontextmanager
async def lifespan(app: FastAPI):
    st = app.state
    s: Settings = st.settings
    for d in (s.data_dir, s.cache_dir):
        d.mkdir(parents=True, exist_ok=True)
    st.uploads.prepare()
    st.tophone.prepare()
    refresher = asyncio.create_task(st.vulns.refresher()) if s.kev_auto_refresh else None
    gb_reaper = asyncio.create_task(st.gameboy.reaper())
    gameboy = st.gameboy
    live = st.gblive
    # Capture closers now so swapping a service later (tests) cannot break shutdown.
    closers = [p.close for p in st.messaging.values()]
    closers += [st.http.aclose, st.maps.http.aclose, st.threads.http.aclose]
    media = st.media
    seclog = st.seclog
    log.info(
        "portal up: %d feeds, edge filter %s (asn data %s), %d sessions restored, %d backup codes",
        len(st.news.feeds), "ON" if s.edge_filter else "OFF", "ok" if st.edge.ready else "MISSING",
        len(st.sessions), st.recovery.remaining(),
    )
    try:
        yield
    finally:
        if refresher is not None:
            refresher.cancel()
        gb_reaper.cancel()
        await live.shutdown()
        async with gameboy.lock:
            await asyncio.to_thread(gameboy.shutdown)
        seclog.flush()
        await media.shutdown()
        for close in closers:
            try:
                await close()
            except Exception:  # pragma: no cover
                log.exception("shutdown error")


def create_app(settings: Settings | None = None) -> FastAPI:
    _logging()
    s = settings or Settings()
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    st = app.state
    st.settings = s
    set_tz(s.tz)
    st.edge = Edge(s)
    st.seclog = SecLog(s.data_dir / "seclog.json", st.edge, s.tz)
    st.sessions = SessionStore(s, s.data_dir / "sessions.json")
    st.recovery = RecoveryCodes(s.data_dir / "recovery.json")
    st.login_guard = LoginGuard(s)
    st.media_tokens = MediaTokens(s)
    st.ws_tickets = WsTickets(st.sessions)
    st.totp = TOTP(s.totp_secret, s.data_dir / "totp.last", s.totp_window)
    st.http = Http()
    st.news = NewsService(s, st.http)
    st.media = LiveStreams(s)
    st.uploads = UploadStore(s.upload_dir, s.upload_min_free_mb, s.ffmpeg_bin)
    st.spotify = SpotifyService(s)
    st.messaging = build_providers(s)
    st.maps = MapsService(s)
    st.threads = ThreadsService(s)
    st.health = HealthService(s)
    st.vulns = VulnService(s, st.http)
    st.tophone = ToPhone(s.files_dir)
    st.gameboy = GameBoy(s.data_dir / "roms", s.data_dir / "gb")
    st.gblive = LiveHub(st.gameboy)

    async def panic(reason: str) -> None:
        """Kill every session, media link and running stream, right now."""
        n = st.sessions.revoke_all()
        m = st.media_tokens.revoke_all() + st.ws_tickets.revoke_all()
        k = await st.media.kill_live() + await st.gblive.shutdown()
        log.warning("PANIC (%s): killed %d sessions, %d media links, %d streams/games", reason, n, m, k)
        st.seclog.event("panic", "", reason[:60])

    st.panic = panic
    app.add_middleware(
        SecurityMiddleware, settings=s, edge=st.edge, sessions=st.sessions, tokens=st.media_tokens,
        tickets=st.ws_tickets,
        panic=panic, revoke_file=s.data_dir / "panic", seclog=st.seclog,
    )
    for r in (home, auth, news, upload, files, security, vulns, spotify, chat, maps, threads, gameboy, cloudphone, musictest):
        app.include_router(r.router)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        if getattr(request.state, "session", None) is None:
            return PlainTextResponse("Not Found" if exc.status_code == 404 else "Error", status_code=exc.status_code)
        msg = "Page not found" if exc.status_code == 404 else str(exc.detail)
        return error_page(request, msg, exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def bad_input(request: Request, exc: RequestValidationError):
        return error_page(request, "Invalid input", 400)

    return app
