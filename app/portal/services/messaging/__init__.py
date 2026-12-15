from ...config import Settings
from .base import CHAT_ID, MAX_REPLY, Chat, Message, MessagingError, Provider
from .telegram import TelegramProvider
from .whatsapp import WhatsAppProvider


def build_providers(settings: Settings) -> dict[str, Provider]:
    providers: list[Provider] = [TelegramProvider(settings), WhatsAppProvider(settings)]
    return {p.key: p for p in providers}


__all__ = ["CHAT_ID", "MAX_REPLY", "Chat", "Message", "MessagingError", "Provider", "build_providers"]
