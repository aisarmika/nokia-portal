"""RSS headlines + clean article text, cached and paginated for a 240px screen."""

from __future__ import annotations

import asyncio
import calendar
import html
import logging
import re
import time
import tomllib
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from zoneinfo import ZoneInfo

import feedparser
from starlette.concurrency import run_in_threadpool

from ..config import Settings
from .http import FetchError, Http

log = logging.getLogger("portal.news")

DEFAULT_FEEDS = [
    {"id": "mm", "name": "Malay Mail", "url": "https://www.malaymail.com/feed/rss/malaysia"},
    {"id": "fmt", "name": "Free Malaysia Today", "url": "https://www.freemalaysiatoday.com/feed/"},
    {"id": "soya", "name": "SoyaCincau", "url": "https://soyacincau.com/feed/"},
    {"id": "thn", "name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"id": "bc", "name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/"},
]
# Shown under Security -> Security news. A feed joins it with group = "security".
DEFAULT_SECURITY_FEEDS = [
    {"id": "mycert", "name": "MyCERT advisories", "url": "https://www.mycert.org.my/portal/rss"},
    {"id": "cisa", "name": "CISA advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml"},
    {"id": "isc", "name": "SANS Internet Storm Center", "url": "https://isc.sans.edu/rssfeed_full.xml"},
    {"id": "k8scve", "name": "Kubernetes CVEs",
     "url": "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/feed.xml"},
    {"id": "awssec", "name": "AWS security bulletins", "url": "https://aws.amazon.com/security/security-bulletins/rss/feed/"},
    {"id": "krebs", "name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/"},
    {"id": "schneier", "name": "Schneier on Security", "url": "https://www.schneier.com/feed/atom/"},
]

_TAG = re.compile(r"<[^>]+>")
_WS = re.compile(r"\s+")
FEED_ID = re.compile(r"^[a-z0-9_-]{1,16}$")


def clean(s: str | None, limit: int) -> str:
    s = _WS.sub(" ", html.unescape(_TAG.sub(" ", s or ""))).strip()
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


def paginate(text: str, size: int) -> list[list[str]]:
    """Split text into pages of <= size chars, breaking on paragraph boundaries
    (and on word boundaries for oversized paragraphs). Each page = list of paras."""
    paras: list[str] = []
    for p in (x.strip() for x in text.splitlines()):
        while len(p) > size:
            cut = p.rfind(". ", 0, size) + 1  # prefer a sentence end...
            if cut < size // 2:
                cut = p.rfind(" ", 0, size)  # ...else a word boundary...
                if cut <= 0:
                    cut = size  # ...else hard cut
            paras.append(p[:cut].strip())
            p = p[cut:].strip()
        if p:
            paras.append(p)
    pages: list[list[str]] = []
    cur: list[str] = []
    n = 0
    for p in paras:
        if cur and n + len(p) > size:
            pages.append(cur)
            cur, n = [], 0
        cur.append(p)
        n += len(p)
    if cur:
        pages.append(cur)
    return pages or [["(no text)"]]


@dataclass
class Feed:
    id: str
    name: str
    url: str
    group: str = "news"


@dataclass
class Headline:
    title: str
    link: str
    published: datetime | None
    summary: str


@dataclass
class Article:
    title: str
    link: str
    pages: list[list[str]]
    extracted: bool = True


@dataclass
class _Cached:
    at: float
    items: list[Headline] = field(default_factory=list)


class NewsService:
    def __init__(self, settings: Settings, http: Http):
        self.s = settings
        self.http = http
        self.tz = ZoneInfo(settings.tz)
        self.all_feeds = self._load_feeds()
        self.feeds = [f for f in self.all_feeds if f.group == "news"]
        self.security_feeds = [f for f in self.all_feeds if f.group == "security"]
        self._cache: dict[str, _Cached] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._articles: OrderedDict[str, Article] = OrderedDict()

    def _load_feeds(self) -> list[Feed]:
        raw = DEFAULT_FEEDS
        if self.s.feeds_file.is_file():
            with open(self.s.feeds_file, "rb") as f:
                raw = tomllib.load(f).get("feed", []) or DEFAULT_FEEDS
        if not any(f.get("group") == "security" for f in raw):
            raw = list(raw) + [dict(f, group="security") for f in DEFAULT_SECURITY_FEEDS]
        feeds: list[Feed] = []
        per_group: dict[str, int] = {}
        for f in raw:
            group = "security" if f.get("group") == "security" else "news"
            fid = str(f.get("id", ""))
            if not FEED_ID.match(fid) or not str(f.get("url", "")).startswith(("http://", "https://")):
                log.warning("skipping invalid feed entry %r", f)
            elif any(x.id == fid for x in feeds):
                log.warning("skipping duplicate feed id %r", fid)
            elif per_group.get(group, 0) < 8:  # keypad slots 1-8 (9 = Home)
                per_group[group] = per_group.get(group, 0) + 1
                feeds.append(Feed(fid, clean(f.get("name") or fid, 30), f["url"], group))
        return feeds

    def feed(self, fid: str) -> Feed | None:
        return next((f for f in self.all_feeds if f.id == fid), None)

    async def headlines(self, fid: str, refresh: bool = False) -> tuple[list[Headline], float]:
        feed = self.feed(fid)
        if feed is None:
            raise KeyError(fid)
        lock = self._locks.setdefault(fid, asyncio.Lock())
        async with lock:
            c = self._cache.get(fid)
            fresh = c and time.time() - c.at < self.s.news_cache_min * 60
            if c and fresh and not refresh:
                return c.items, c.at
            try:
                _, data = await self.http.get_public(feed.url, max_bytes=3 * 1024 * 1024)
                parsed = await run_in_threadpool(feedparser.parse, data)
                items = [self._headline(e) for e in parsed.entries[: self.s.news_items]]
                items = [i for i in items if i.link]
                if not items and c:
                    return c.items, c.at
                self._cache[fid] = _Cached(time.time(), items)
            except FetchError as e:
                log.warning("feed %s failed: %s", fid, e)
                if c:  # serve stale rather than nothing
                    return c.items, c.at
                raise
            return self._cache[fid].items, self._cache[fid].at

    def _headline(self, e) -> Headline:
        pp = e.get("published_parsed") or e.get("updated_parsed")
        dt = datetime.fromtimestamp(calendar.timegm(pp), self.tz) if pp else None
        link = e.get("link", "")
        return Headline(
            title=clean(e.get("title"), 140) or "(untitled)",
            link=link if link.startswith(("http://", "https://")) else "",
            published=dt,
            summary=clean(e.get("summary"), 400),
        )

    async def article(self, fid: str, idx: int) -> Article:
        items, _ = await self.headlines(fid)
        if not 0 <= idx < len(items):
            raise KeyError(idx)
        h = items[idx]
        if h.link in self._articles:
            self._articles.move_to_end(h.link)
            return self._articles[h.link]
        text = ""
        try:
            # Only links that came from a configured feed are ever fetched.
            url, data = await self.http.get_public(h.link, max_bytes=4 * 1024 * 1024)
            text = await run_in_threadpool(_extract, data, url)
        except FetchError as e:
            log.info("article fetch failed (%s): %s", fid, e)
        art = Article(
            title=h.title,
            link=h.link,
            pages=paginate(text or h.summary or "Could not extract this article.", self.s.article_page_chars),
            extracted=bool(text),
        )
        self._articles[h.link] = art
        while len(self._articles) > 40:
            self._articles.popitem(last=False)
        return art


def _extract(data: bytes, url: str) -> str:
    import trafilatura

    text = trafilatura.extract(
        data,
        url=url,
        include_comments=False,
        include_tables=False,
        include_images=False,
        include_links=False,
        favor_precision=True,
        deduplicate=True,
    )
    return text or ""
