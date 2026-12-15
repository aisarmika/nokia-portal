"""WhatsApp via a self-hosted whatsmeow REST bridge
(github.com/aldinokemal/go-whatsapp-web-multidevice, `whatsapp` compose profile).

WARNING: unofficial clients violate WhatsApp's ToS and accounts can be banned.
Prefer Telegram. Endpoints follow the bridge's docs/openapi.yaml (v7+).
"""

from __future__ import annotations

import logging
from datetime import datetime
from urllib.parse import quote

import httpx

from ...config import Settings
from .base import Chat, Message, MessagingError

log = logging.getLogger("portal.whatsapp")


def _ts(v) -> datetime | None:
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


class WhatsAppProvider:
    key = "wa"
    name = "WhatsApp"

    def __init__(self, settings: Settings):
        self.s = settings
        self._http: httpx.AsyncClient | None = None

    @property
    def configured(self) -> bool:
        return bool(self.s.whatsapp_url)

    def _client(self) -> httpx.AsyncClient:
        if not self.configured:
            raise MessagingError("WhatsApp bridge not set up")
        if self._http is None:
            auth = None
            if ":" in self.s.whatsapp_basic_auth:
                u, p = self.s.whatsapp_basic_auth.split(":", 1)
                auth = httpx.BasicAuth(u, p)
            self._http = httpx.AsyncClient(base_url=self.s.whatsapp_url.rstrip("/"), auth=auth, timeout=10)
        return self._http

    async def _get(self, path: str, **params):
        try:
            r = await self._client().get(path, params=params)
            r.raise_for_status()
            return (r.json() or {}).get("results") or {}
        except (httpx.HTTPError, ValueError) as e:
            raise MessagingError(f"bridge error: {type(e).__name__}") from e

    async def chats(self, unread_only: bool) -> list[Chat]:
        # The bridge has no unread counter; show the most recent chats instead.
        res = await self._get("/chats", limit=15, offset=0, archived="false")
        out = []
        for c in res.get("data") or []:
            jid = c.get("jid", "")
            if jid.endswith("@newsletter") or jid == "status@broadcast":
                continue  # no channels / status feed
            out.append(Chat(id=jid, title=(c.get("name") or jid.split("@")[0])[:40], when=_ts(c.get("last_message_time"))))
        return out

    async def messages(self, chat_id: str, limit: int = 10):
        res = await self._get(f"/chat/{quote(chat_id, safe='')}/messages", limit=limit, offset=0)
        msgs = [
            Message(
                sender="Me" if m.get("is_from_me") else (m.get("sender_display_name") or "?")[:20],
                text=(m.get("content") or "[media]")[:1000],
                when=_ts(m.get("timestamp")),
                outgoing=bool(m.get("is_from_me")),
            )
            for m in res.get("data") or []
        ]
        msgs.sort(key=lambda m: m.when or datetime.min)
        title = (res.get("chat_info") or {}).get("name") or chat_id.split("@")[0]
        return title, msgs

    async def send(self, chat_id: str, text: str) -> None:
        try:
            r = await self._client().post("/send/message", json={"phone": chat_id, "message": text})
            r.raise_for_status()
        except httpx.HTTPError as e:
            raise MessagingError(f"send failed: {type(e).__name__}") from e

    async def close(self) -> None:
        if self._http is not None:
            await self._http.aclose()
