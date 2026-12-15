"""Telegram via Telethon (your own user account, MTProto, self-hosted session).

One-time login (interactive, asks for phone + code):
    docker compose run --rm app python -m portal.cli telegram-login
"""

from __future__ import annotations

import asyncio
import logging

from ...config import Settings
from .base import Chat, Message, MessagingError

log = logging.getLogger("portal.telegram")


def _media_label(m) -> str:
    if m.photo:
        return "[photo]"
    if m.voice:
        return "[voice]"
    if m.video:
        return "[video]"
    if m.sticker:
        return "[sticker]"
    if m.document:
        return "[file]"
    return "[media]" if m.media else ""


class TelegramProvider:
    key = "tg"
    name = "Telegram"

    def __init__(self, settings: Settings):
        self.s = settings
        self.session_path = settings.data_dir / "telegram" / "portal"
        self._client = None
        self._lock = asyncio.Lock()

    @property
    def configured(self) -> bool:
        return bool(self.s.telegram_api_id and self.s.telegram_api_hash) and self.session_path.with_suffix(
            ".session"
        ).is_file()

    def make_client(self):
        from telethon import TelegramClient

        self.session_path.parent.mkdir(parents=True, exist_ok=True)
        return TelegramClient(
            str(self.session_path),
            self.s.telegram_api_id,
            self.s.telegram_api_hash,
            device_model="Nokia Portal",
            receive_updates=False,  # pull-only: no background update stream
        )

    async def _c(self):
        if not self.configured:
            raise MessagingError("Telegram not set up")
        async with self._lock:
            if self._client is None:
                self._client = self.make_client()
            if not self._client.is_connected():
                await self._client.connect()
            if not await self._client.is_user_authorized():
                raise MessagingError("Telegram session expired; run telegram-login")
            return self._client

    async def chats(self, unread_only: bool) -> list[Chat]:
        c = await self._c()
        out = []
        async for d in c.iter_dialogs(limit=40, archived=False):
            if d.is_channel and not d.is_group:
                continue  # no broadcast channels
            if unread_only and not d.unread_count:
                continue
            m = d.message
            out.append(
                Chat(
                    id=str(d.id),
                    title=(d.name or "?")[:40],
                    unread=d.unread_count,
                    last=((m.message if m else "") or (_media_label(m) if m else ""))[:60],
                    when=m.date if m else None,
                )
            )
            if len(out) >= 15:
                break
        return out

    async def messages(self, chat_id: str, limit: int = 10):
        c = await self._c()
        try:
            entity = await c.get_entity(int(chat_id))
        except (ValueError, TypeError) as e:
            raise MessagingError("Unknown chat") from e
        msgs = []
        async for m in c.iter_messages(entity, limit=limit):
            sender = "Me" if m.out else (getattr(m.sender, "first_name", None) or getattr(m.sender, "title", None) or "?")
            msgs.append(Message(sender[:20], (m.message or _media_label(m))[:1000], m.date, m.out))
        await c.send_read_acknowledge(entity)
        title = getattr(entity, "title", None) or " ".join(
            filter(None, [getattr(entity, "first_name", ""), getattr(entity, "last_name", "")])
        )
        return title or "Chat", list(reversed(msgs))

    async def send(self, chat_id: str, text: str) -> None:
        c = await self._c()
        await c.send_message(int(chat_id), text, link_preview=False)

    async def close(self) -> None:
        if self._client is not None:
            await self._client.disconnect()
