"""Server-side state: sessions, login lockouts and single-claim media links.

Sessions are saved to data/sessions.json (mode 0600) so restarts and updates
don't log you out; Panic wipes the file. The cookie only carries a random
session ID; the store keeps its SHA-256, so the file (or a memory dump) can't
be turned back into a usable cookie. Lockouts and media links stay in memory.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import ipaddress
import secrets
import time
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlencode

from ..config import Settings

log = logging.getLogger("portal.security")


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Session:
    key: str
    created: float
    expires: float
    binding: str
    stepup_at: float
    csrf: str
    ip: str = ""  # where it logged in (display only)
    ua: str = ""
    seen: float = 0.0  # last request (not persisted on every hit)

    @property
    def sid(self) -> str:
        """Short display id. Not a secret: the cookie is the token, this is a
        prefix of its hash."""
        return self.key[:10]


class SessionStore:
    def __init__(self, s: Settings, path: Path | None = None):
        self.s = s
        self.clock = time.time
        self.path = path
        self._salt = secrets.token_bytes(32)  # re-rolled by Panic: old bindings die
        self._sessions: dict[str, Session] = {}
        self._load()

    # ---- persistence ------------------------------------------------------------
    def _load(self) -> None:
        if self.path is None or not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text())
            self._salt = bytes.fromhex(data["salt"])
            now = self.clock()
            for d in data["sessions"]:
                sess = Session(**d)
                if sess.expires > now:
                    self._sessions[sess.key] = sess
        except (OSError, ValueError, KeyError, TypeError):
            log.error("session file %s unreadable: starting with no sessions", self.path)
            self._salt = secrets.token_bytes(32)
            self._sessions = {}

    def _save(self) -> None:
        if self.path is None:
            return
        data = {"salt": self._salt.hex(), "sessions": [asdict(v) for v in self._sessions.values()]}
        tmp = self.path.with_suffix(".tmp")
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f)
            os.replace(tmp, self.path)
        except OSError:
            log.exception("could not save sessions to %s", self.path)

    def binding(self, client_ip: str | None, user_agent: str) -> str:
        """hash(client subnet + User-Agent). Opera's own proxy IPs vary per
        request, so this uses the carrier IP Opera reports, not the proxy's."""
        subnet = bind_subnet(client_ip, self.s)
        ua = user_agent if self.s.session_bind_ua else ""
        return hashlib.sha256(self._salt + f"{subnet}|{ua}".encode()).hexdigest()

    def create(self, binding: str, ip: str = "", ua: str = "") -> tuple[str, Session]:
        self._gc()
        token = secrets.token_urlsafe(32)
        now = self.clock()
        sess = Session(_h(token), now, now + self.s.session_ttl_s, binding, now, secrets.token_urlsafe(18),
                       ip=ip[:45], ua=ua[:120], seen=now)
        self._sessions[sess.key] = sess
        self._save()
        return token, sess

    def get(self, token: str | None, binding: str) -> tuple[Session | None, str]:
        if not token:
            return None, "none"
        sess = self._sessions.get(_h(token))
        if sess is None:
            return None, "unknown"
        if self.clock() > sess.expires:
            del self._sessions[sess.key]
            self._save()
            return None, "expired"
        if not secrets.compare_digest(sess.binding, binding):
            # Cookie replayed from another network/browser (or the IP moved
            # out of the bound subnet): kill it rather than just refuse.
            del self._sessions[sess.key]
            self._save()
            return None, "binding"
        sess.seen = self.clock()
        return sess, "ok"

    def stepped_up(self, sess: Session) -> bool:
        return self.clock() - sess.stepup_at <= self.s.stepup_ttl_s

    def mark_stepped_up(self, sess: Session) -> None:
        sess.stepup_at = self.clock()
        self._save()

    def active(self, sess: Session) -> bool:
        """Still logged in? (For long-lived connections: End/PANIC/expiry.)"""
        return self._sessions.get(sess.key) is sess and self.clock() <= sess.expires

    def revoke(self, sess: Session) -> None:
        self._sessions.pop(sess.key, None)
        self._save()

    def all(self) -> list[Session]:
        self._gc()
        return sorted(self._sessions.values(), key=lambda v: v.created, reverse=True)

    def revoke_sid(self, sid: str) -> bool:
        hits = [v for v in self._sessions.values() if v.sid == sid]
        if len(hits) != 1:
            return False
        self.revoke(hits[0])
        return True

    def revoke_all(self) -> int:
        n = len(self._sessions)
        self._sessions.clear()
        self._salt = secrets.token_bytes(32)
        self._save()
        return n

    def __len__(self) -> int:
        return len(self._sessions)

    def _gc(self) -> None:
        now = self.clock()
        dead = [k for k, v in self._sessions.items() if v.expires < now]
        for k in dead:
            del self._sessions[k]
        if dead:
            self._save()


class LoginGuard:
    """N wrong codes per client IP -> ban; plus a global ceiling."""

    def __init__(self, s: Settings):
        self.limit = s.login_fail_limit
        self.ban_s = s.login_ban_s
        self.global_limit = s.login_global_fail_limit
        self.clock = time.time
        self._fails: dict[str, deque] = {}
        self._banned: dict[str, float] = {}
        self._global: deque = deque()
        self._global_until = 0.0

    def locked_for(self, ip: str) -> int:
        now = self.clock()
        until = max(self._banned.get(ip, 0.0), self._global_until)
        return max(0, int(until - now) + 1) if until > now else 0

    def fail(self, ip: str) -> int:
        """Record a wrong code. Returns tries left before a ban (0 = banned now)."""
        now = self.clock()
        q = self._fails.setdefault(ip, deque())
        q.append(now)
        while q and q[0] < now - self.ban_s:
            q.popleft()
        if len(q) >= self.limit:
            self._banned[ip] = now + self.ban_s
            q.clear()
            left = 0
        else:
            left = self.limit - len(q)
        if self.global_limit:
            self._global.append(now)
            while self._global and self._global[0] < now - self.ban_s:
                self._global.popleft()
            if len(self._global) >= self.global_limit:
                self._global_until = now + self.ban_s
                self._global.clear()
        if len(self._fails) > 5000:
            self._fails.clear()
        return left

    def success(self, ip: str) -> None:
        self._fails.pop(ip, None)


@dataclass
class _Link:
    path: str
    expires: float
    claimed_by: str | None = None


def bind_subnet(client_ip: str | None, s: Settings) -> str:
    """The client's network (/16 IPv4, /48 IPv6 by default). Mobile carriers
    rotate a phone's IP every few minutes (seen live on U Mobile), so sessions
    and claimed media links are bound to the subnet, not the exact address."""
    if not client_ip:
        return "none"
    try:
        ip = ipaddress.ip_address(client_ip)
    except ValueError:
        return client_ip
    p = s.session_bind_v4_prefix if ip.version == 4 else s.session_bind_v6_prefix
    return str(ipaddress.ip_network(f"{ip}/{p}", strict=False))


class MediaTokens:
    """Links for the phone's native player, which fetches media directly
    (not through Opera) and without the browser's cookie.

    A link must be *claimed* within `media_link_ttl_s` (60 s). The first client
    to use it owns it; afterwards only that client's subnet (same prefix as the
    session binding) may use it. Players send HEAD, GET and Range requests on
    separate connections, so strict one-request-only links would break playback
    and seeking, and carriers rotate the phone's exact IP mid-song. A link copied out of Opera's
    proxy logs is useless after 60 s or once the phone has claimed it.
    """

    def __init__(self, s: Settings):
        self.s = s
        self.clock = time.time
        self._links: dict[str, _Link] = {}

    def token(self, path: str, ttl: int | None = None) -> str:
        """A fresh single-claim token for this exact (decoded) path."""
        self._gc()
        token = secrets.token_urlsafe(18)
        self._links[_h(token)] = _Link(path, self.clock() + (ttl or self.s.media_link_ttl_s))
        return token

    def issue(self, path: str, ttl: int | None = None) -> str:
        return f"{path}?{urlencode({'t': self.token(path, ttl)})}"

    def check(self, path: str, token: str | None, client_ip: str) -> bool:
        if not token:
            return False
        link = self._links.get(_h(token))
        if link is None or link.path != path or self.clock() > link.expires:
            return False
        owner = bind_subnet(client_ip, self.s)
        if link.claimed_by is None:
            link.claimed_by = owner
            link.expires = self.clock() + self.s.media_claim_ttl_s
            return True
        return secrets.compare_digest(link.claimed_by.encode(), owner.encode())

    def revoke_all(self) -> int:
        n = len(self._links)
        self._links.clear()
        return n

    def _gc(self) -> None:
        now = self.clock()
        if len(self._links) > 200:
            for k in [k for k, v in self._links.items() if v.expires < now]:
                del self._links[k]
        if len(self._links) > 2000:  # flood guard: drop oldest unclaimed
            for k in [k for k, v in self._links.items() if v.claimed_by is None][:1000]:
                del self._links[k]


class WsTickets:
    """One-time passes for the live Game Boy WebSocket.

    Cloud Phone opens WebSockets from its own servers WITHOUT forwarding the
    phone's IP (seen live), so the cookie's subnet binding can never match
    there, and a mismatch would kill the login. Instead the page asks for a
    ticket over a normal, fully checked HTTP request (GET /cp/ticket), and the
    WebSocket presents it: single use, 60 s, tied to that session, and dead as
    soon as the session is (End, PANIC, expiry)."""

    TTL_S = 60

    def __init__(self, sessions: SessionStore):
        self.sessions = sessions
        self.clock = time.time
        self._t: dict[str, tuple[Session, float]] = {}

    def issue(self, sess: Session) -> str:
        now = self.clock()
        self._t = {k: v for k, v in self._t.items() if v[1] > now}
        if len(self._t) > 1000:
            self._t.clear()
        token = secrets.token_urlsafe(24)
        self._t[_h(token)] = (sess, now + self.TTL_S)
        return token

    def claim(self, token: str | None) -> Session | None:
        if not token or len(token) > 64:
            return None
        hit = self._t.pop(_h(token), None)
        if hit is None:
            return None
        sess, until = hit
        if self.clock() > until or not self.sessions.active(sess):
            return None
        return sess

    def revoke_all(self) -> int:
        n = len(self._t)
        self._t.clear()
        return n
