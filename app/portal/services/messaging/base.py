"""Provider-neutral messaging interface (text only, no media auto-download)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

CHAT_ID = re.compile(r"^[0-9A-Za-z@._:+-]{1,80}$")
MAX_REPLY = 1000


@dataclass
class Chat:
    id: str
    title: str
    unread: int = 0
    last: str = ""
    when: datetime | None = None


@dataclass
class Message:
    sender: str
    text: str
    when: datetime | None
    outgoing: bool = False


class MessagingError(Exception):
    pass


class Provider(Protocol):
    key: str
    name: str

    @property
    def configured(self) -> bool: ...

    async def chats(self, unread_only: bool) -> list[Chat]: ...

    async def messages(self, chat_id: str, limit: int = 10) -> tuple[str, list[Message]]: ...

    async def send(self, chat_id: str, text: str) -> None: ...

    async def close(self) -> None: ...
