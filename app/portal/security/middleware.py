"""Pure-ASGI gate in front of every request.

1. Edge filter: HTML only via Opera Mini proxies carrying a Malaysian carrier
   client IP; media only directly from a Malaysian carrier IP. Else 403.
2. Rate limit per client (carrier) IP.
3. Auth: media -> single-claim link token; pages -> server-side session
   (cookie bound to client subnet + User-Agent); Tier 2 -> fresh step-up.
4. Response headers: strict CSP and no-store/no-cache/private + Pragma on
   EVERYTHING, so Opera's servers keep no copies. Logs never contain query
   strings or cookies.
5. WebSockets (only the live Game Boy, /cp/ws) pass the same edge and rate
   checks plus an Origin check, and authenticate with a one-time ticket from
   GET /cp/ticket instead of the cookie: Cloud Phone opens them from its own
   servers without the phone's IP, so the cookie's subnet binding cannot
   match there (and a mismatch would kill the login).
"""

from __future__ import annotations

import logging
import time
from urllib.parse import parse_qs, quote

from starlette.datastructures import MutableHeaders
from starlette.requests import cookie_parser
from starlette.responses import PlainTextResponse, RedirectResponse, Response

from ..config import Settings
from .edge import Edge
from .ratelimit import RateLimiter
from .sessions import MediaTokens, SessionStore, WsTickets

log = logging.getLogger("portal.access")
sec = logging.getLogger("portal.security")

MEDIA_PREFIXES = ("/spotify/stream.mp3", "/files/get/")
TIER2_PREFIXES = ("/chat", "/threads", "/upload")
OPEN_PATHS = {"/login"}
GAME_PREFIXES = ("/gb", "/cp")
WS_PATHS = {"/cp/ws"}

SECURITY_HEADERS = {
    "content-security-policy": (
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
        "media-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cross-origin-resource-policy": "same-origin",
}
NO_CACHE = {
    "cache-control": "no-store, no-cache, must-revalidate, private",
    "pragma": "no-cache",
    "expires": "0",
}


def is_tier2(path: str) -> bool:
    return any(path == p or path.startswith(p + "/") for p in TIER2_PREFIXES)


def is_game(path: str) -> bool:
    return any(path == p or path.startswith(p + "/") for p in GAME_PREFIXES)


def _not_found() -> Response:
    return PlainTextResponse("Not Found", status_code=404)


class SecurityMiddleware:
    def __init__(self, app, settings: Settings, edge: Edge, sessions: SessionStore,
                 tokens: MediaTokens, panic, revoke_file, seclog=None, tickets: WsTickets | None = None):
        self.app = app
        self.s = settings
        self.edge = edge
        self.sessions = sessions
        self.tokens = tokens
        self.tickets = tickets
        self.panic = panic
        self.revoke_file = revoke_file
        self.seclog = seclog
        self._revoke_seen = self._revoke_mtime()
        self.general = RateLimiter(settings.rate_limit_per_min)
        self.media = RateLimiter(settings.media_rate_limit_per_min)
        self.game = RateLimiter(settings.game_rate_limit_per_min)

    def _revoke_mtime(self) -> int:
        try:
            return self.revoke_file.stat().st_mtime_ns
        except OSError:
            return 0

    async def __call__(self, scope, receive, send):
        if scope["type"] == "websocket":
            return await self._websocket(scope, receive, send)
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path: str = scope["path"]

        if path == "/healthz":  # container healthcheck only, never via the proxy
            raw = (scope.get("client") or ("",))[0]
            if raw in ("127.0.0.1", "::1"):
                return await self.app(scope, receive, send)
            return await _not_found()(scope, receive, send)

        # Out-of-band kill switch: `python -m portal.cli panic` touches a file.
        m = self._revoke_mtime()
        if m != self._revoke_seen:
            self._revoke_seen = m
            await self.panic("cli")

        t0 = time.monotonic()
        origin = self.edge.classify(scope)
        state = scope.setdefault("state", {})
        state.update(origin=origin, client_ip=origin.key, session=None)
        status = [0]

        async def send_wrapped(message):
            if message["type"] == "http.response.start":
                status[0] = message["status"]
                h = MutableHeaders(scope=message)
                for k, v in SECURITY_HEADERS.items():
                    h.setdefault(k, v)
                for k, v in NO_CACHE.items():
                    h[k] = v
            await send(message)

        try:
            rejection = self._gate(scope, state, origin, path)
            if rejection is not None:
                await rejection(scope, receive, send_wrapped)
            else:
                await self.app(scope, receive, send_wrapped)
        finally:
            log.info(
                "%s %s %s %s %d %.0fms",
                origin.key,
                "opera" if origin.via_opera else "direct",
                scope["method"],
                path,  # never the query string (codes, tokens, searches)
                status[0],
                (time.monotonic() - t0) * 1000,
            )

    def _gate(self, scope, state: dict, origin, path: str) -> Response | None:
        if path == "/favicon.ico":
            return Response(status_code=204)
        is_media = path.startswith(MEDIA_PREFIXES)

        ok, why = self.edge.allowed(origin, media=is_media, path=path)
        if not ok:
            sec.warning("edge refused %s (peer %s, %s) %s", origin.key, origin.peer, why, path)
            if self.seclog is not None:
                self.seclog.refused(origin.key, path, why)
            return PlainTextResponse("Forbidden", status_code=403)

        limiter = self.media if is_media else self.game if is_game(path) else self.general
        ok, retry = limiter.hit(origin.key)
        if not ok:
            return PlainTextResponse("Too many requests", status_code=429, headers={"Retry-After": str(retry)})

        if is_media:
            qs = parse_qs(scope.get("query_string", b"").decode("latin-1"))
            if self.tokens.check(path, (qs.get("t") or [None])[0], origin.key):
                return None
            return _not_found()

        sess = self._session(scope, state, origin)

        if path in OPEN_PATHS:
            return None
        if sess is None:
            if path == "/" and scope["method"] == "GET":
                return RedirectResponse("/login", status_code=303)
            if path in ("/cp", "/cp/") and scope["method"] == "GET":  # the Cloud Phone widget's start URL
                return RedirectResponse("/login?next=/cp/", status_code=303)
            return _not_found()
        if is_tier2(path) and not self.sessions.stepped_up(sess):
            return RedirectResponse(f"/login/step-up?next={quote(path)}", status_code=303)
        return None

    def _session(self, scope, state: dict, origin):
        cookies: dict[str, str] = {}
        ua = ""
        for k, v in scope.get("headers", []):
            if k == b"cookie":
                cookies.update(cookie_parser(v.decode("latin-1")))
            elif k == b"user-agent":
                ua = v.decode("latin-1")
        # Cloud Phone does not forward the phone's IP on every request (never on
        # WebSockets), so its sessions are bound to "via CloudMosa" + User-Agent;
        # its edge check still requires a Malaysian carrier IP whenever one is sent.
        net = "cloudphone" if origin.via_cloudphone else (str(origin.client) if origin.client else None)
        binding = self.sessions.binding(net, ua)
        state["binding"] = binding
        sess, reason = self.sessions.get(cookies.get(self.s.cookie_name), binding)
        if reason == "binding":
            sec.warning("session cookie presented from a different subnet/User-Agent by %s: session killed", origin.key)
            if self.seclog is not None:
                self.seclog.event("hijack", origin.key)
        state["session"] = sess
        return sess

    async def _websocket(self, scope, receive, send):
        """Same gate as pages; a refusal closes before accept (HTTP 403)."""
        path: str = scope["path"]
        origin = self.edge.classify(scope)
        state = scope.setdefault("state", {})
        state.update(origin=origin, client_ip=origin.key, session=None)
        why = ""
        ok, edge_why = self.edge.allowed(origin, media=False, path=path)
        if path not in WS_PATHS:
            why = "no such websocket"
        elif not ok:
            why = edge_why
            if self.seclog is not None:
                self.seclog.refused(origin.key, path, edge_why)
        elif not self.game.hit(origin.key)[0]:
            why = "rate limited"
        elif not _same_origin(scope):
            why = "cross-site websocket"
            if self.seclog is not None:
                self.seclog.event("hijack", origin.key, "websocket origin")
        else:
            qs = parse_qs(scope.get("query_string", b"").decode("latin-1"))
            sess = self.tickets.claim((qs.get("t") or [None])[0]) if self.tickets else None
            if sess is None:
                why = "no valid ticket"
            state["session"] = sess
        hdr = {k for k, _ in scope.get("headers", [])}
        log.info("%s %s WS %s %s (cookie %s, phone ip %s)", origin.key, "cloudphone" if origin.via_cloudphone else
                 "opera" if origin.via_opera else "direct", path, why or "open",
                 "yes" if b"cookie" in hdr else "no", "yes" if origin.client and origin.client != origin.peer else "no")
        if why:
            if why not in ("no valid ticket", "no such websocket"):
                sec.warning("websocket refused %s (%s) %s", origin.key, why, path)
            await send({"type": "websocket.close", "code": 1008})
            return
        await self.app(scope, receive, send)


def _same_origin(scope) -> bool:
    """Browsers always send Origin on WebSockets; it must be this site."""
    h = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope.get("headers", []) if k in (b"origin", b"host")}
    o, host = h.get("origin", ""), h.get("host", "")
    return bool(o and host) and o.split("://", 1)[-1].rstrip("/").lower() == host.lower()
