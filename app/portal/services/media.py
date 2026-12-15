"""Registry of running live relays, so Panic can cut them all at once.

Live audio doesn't reach the Nokia: Opera Mini turns stream links into
downloads that never finish (tested Dec 2026), so YouTube was dropped and the
Nokia has no "listen" link. The Spotify relay (/spotify/stream.mp3) remains
only for other players; only finished files work on the phone.
"""

from __future__ import annotations

import logging

from ..config import Settings

log = logging.getLogger("portal.media")


class LiveStreams:
    def __init__(self, settings: Settings):
        self.s = settings
        self.active = 0
        self._cleanups: set = set()

    def register_live(self, cleanup) -> None:
        """Every live relay registers its cleanup so Panic can cut it."""
        self._cleanups.add(cleanup)

    def unregister_live(self, cleanup) -> None:
        self._cleanups.discard(cleanup)

    async def kill_live(self) -> int:
        cleanups = list(self._cleanups)
        for c in cleanups:
            try:
                await c()
            except Exception:  # pragma: no cover
                log.exception("kill_live")
        self._cleanups.clear()
        return len(cleanups)

    async def shutdown(self) -> None:
        await self.kill_live()
