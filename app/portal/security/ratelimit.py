"""In-memory token-bucket rate limiter (single uvicorn worker by design)."""

from __future__ import annotations

import time


class RateLimiter:
    """`limit` requests per `window` seconds per key, with burst == limit."""

    def __init__(self, limit: int, window: float = 60.0, max_keys: int = 10_000):
        self.capacity = float(limit)
        self.rate = limit / window
        self.max_keys = max_keys
        self._b: dict[str, tuple[float, float]] = {}

    def hit(self, key: str, cost: float = 1.0) -> tuple[bool, int]:
        """Consume a token. Returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        tokens, last = self._b.get(key, (self.capacity, now))
        tokens = min(self.capacity, tokens + (now - last) * self.rate)
        if tokens >= cost:
            self._b[key] = (tokens - cost, now)
            self._gc()
            return True, 0
        self._b[key] = (tokens, now)
        return False, max(1, int((cost - tokens) / self.rate) + 1)

    def blocked(self, key: str) -> bool:
        """True if the next hit would be refused (without consuming)."""
        now = time.monotonic()
        tokens, last = self._b.get(key, (self.capacity, now))
        return min(self.capacity, tokens + (now - last) * self.rate) < 1.0

    def _gc(self) -> None:
        if len(self._b) <= self.max_keys:
            return
        now = time.monotonic()
        full = [k for k, (t, last) in self._b.items() if t + (now - last) * self.rate >= self.capacity]
        for k in full:
            del self._b[k]
        if len(self._b) > self.max_keys:  # still too many: drop oldest half
            for k in sorted(self._b, key=lambda k: self._b[k][1])[: len(self._b) // 2]:
                del self._b[k]
