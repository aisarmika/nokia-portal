"""Shared outbound HTTP client with SSRF guard and response size caps."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urljoin, urlsplit

import httpx

UA = "Mozilla/5.0 (X11; Linux aarch64) PiPortal/1.0"


class FetchError(Exception):
    pass


async def assert_public_url(url: str) -> None:
    """Reject non-http(s) URLs and hosts resolving to private/loopback ranges."""
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise FetchError("unsupported URL")
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(u.hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise FetchError(f"DNS failed for {u.hostname}") from e
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise FetchError("destination not allowed")


class Http:
    def __init__(self):
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(12.0, connect=6.0),
            headers={"User-Agent": UA, "Accept-Language": "en,ms;q=0.8"},
            follow_redirects=False,
        )

    async def get_public(self, url: str, max_bytes: int, max_redirects: int = 5) -> tuple[str, bytes]:
        """GET an untrusted URL, checking every redirect hop. Truncates at max_bytes."""
        for _ in range(max_redirects + 1):
            await assert_public_url(url)
            try:
                async with self.client.stream("GET", url) as r:
                    if r.is_redirect and "location" in r.headers:
                        url = urljoin(url, r.headers["location"])
                        continue
                    if r.status_code >= 400:
                        raise FetchError(f"HTTP {r.status_code}")
                    buf = bytearray()
                    async for chunk in r.aiter_bytes():
                        buf += chunk
                        if len(buf) >= max_bytes:
                            break
                    return str(r.url), bytes(buf[:max_bytes])
            except httpx.HTTPError as e:
                raise FetchError(type(e).__name__) from e
        raise FetchError("too many redirects")

    async def aclose(self):
        await self.client.aclose()
