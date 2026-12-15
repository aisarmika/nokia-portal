"""Minimal Threads client (Meta's official Threads API).

Only: publish text posts, list *your own* posts, read and answer replies to
them. There is deliberately no feed/timeline.

Token: a long-lived user token with scopes threads_basic,
threads_content_publish, threads_read_replies, threads_manage_replies.
Long-lived tokens last 60 days; this module refreshes them automatically
when older than 30 days and stores the new one in /data/threads/token.json.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime

import httpx

from ..config import Settings

log = logging.getLogger("portal.threads")

API = "https://graph.threads.net/v1.0"
POST_ID = re.compile(r"^[0-9]{1,30}$")
MAX_POST = 500


class ThreadsError(Exception):
    pass


@dataclass
class Post:
    id: str
    text: str
    when: datetime | None
    author: str = ""
    replies: int | None = None


def _ts(v) -> datetime | None:
    try:
        return datetime.fromisoformat(v)
    except (TypeError, ValueError):
        return None


class ThreadsService:
    def __init__(self, settings: Settings):
        self.s = settings
        self.token_file = settings.data_dir / "threads" / "token.json"
        self.http = httpx.AsyncClient(timeout=15)
        self._lock = asyncio.Lock()

    def _stored(self) -> dict:
        try:
            return json.loads(self.token_file.read_text())
        except (OSError, ValueError):
            return {}

    @property
    def token(self) -> str:
        return self._stored().get("access_token") or self.s.threads_access_token

    @property
    def configured(self) -> bool:
        return bool(self.token)

    async def refresh(self, force: bool = False) -> bool:
        st = self._stored()
        if not force and time.time() - st.get("refreshed_at", 0) < 30 * 86400 and st.get("access_token"):
            return False
        if not force and not st:
            # first run with an env token: record it, refresh only when it ages
            self._save({"access_token": self.s.threads_access_token, "refreshed_at": time.time()})
            return False
        r = await self.http.get(
            "https://graph.threads.net/refresh_access_token",
            params={"grant_type": "th_refresh_token", "access_token": self.token},
        )
        data = self._check(r)
        self._save({"access_token": data["access_token"], "refreshed_at": time.time()})
        log.info("Threads token refreshed (expires in %ss)", data.get("expires_in"))
        return True

    def _save(self, d: dict) -> None:
        self.token_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.token_file.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(d, f)
        tmp.replace(self.token_file)

    @staticmethod
    def _check(r: httpx.Response) -> dict:
        try:
            data = r.json()
        except ValueError:
            raise ThreadsError(f"HTTP {r.status_code}")
        if r.status_code >= 400 or "error" in data:
            raise ThreadsError((data.get("error") or {}).get("message", f"HTTP {r.status_code}")[:200])
        return data

    async def _call(self, method: str, path: str, **params) -> dict:
        if not self.configured:
            raise ThreadsError("Threads not configured")
        async with self._lock:
            try:
                await self.refresh()
            except (ThreadsError, httpx.HTTPError) as e:
                log.warning("token refresh failed: %s", e)
        params["access_token"] = self.token
        try:
            r = await self.http.request(method, f"{API}/{path}", params=params)
        except httpx.HTTPError as e:
            raise ThreadsError(type(e).__name__) from e
        return self._check(r)

    async def my_posts(self, limit: int = 10) -> list[Post]:
        d = await self._call("GET", "me/threads", fields="id,text,timestamp,media_type", limit=limit)
        return [
            Post(p["id"], (p.get("text") or f"[{p.get('media_type', 'post').lower()}]")[:300], _ts(p.get("timestamp")))
            for p in d.get("data", [])
        ]

    async def post(self, pid: str) -> Post:
        p = await self._call("GET", pid, fields="id,text,timestamp,username")
        return Post(p["id"], (p.get("text") or "")[:500], _ts(p.get("timestamp")), p.get("username", ""))

    async def replies(self, pid: str) -> list[Post]:
        d = await self._call("GET", f"{pid}/replies", fields="id,text,username,timestamp", reverse="false")
        return [Post(p["id"], (p.get("text") or "")[:300], _ts(p.get("timestamp")), p.get("username", "")) for p in d.get("data", [])][:15]

    async def publish(self, text: str, reply_to: str | None = None) -> str:
        params = {"media_type": "TEXT", "text": text}
        if reply_to:
            params["reply_to_id"] = reply_to
        c = await self._call("POST", "me/threads", **params)
        p = await self._call("POST", "me/threads_publish", creation_id=c["id"])
        return p.get("id", "")
