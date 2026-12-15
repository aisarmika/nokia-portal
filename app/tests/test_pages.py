"""Every screen must stay under the 5 KB budget and use unique keypad shortcuts."""

import re
from datetime import datetime, timezone

import pytest
from conftest import login

from portal.services.maps import Place, Route, Step
from portal.services.messaging.base import Chat, Message
from portal.services.news import Article, Headline
from portal.services.spotify import Item, NowPlaying
from portal.services.threads import Post

BUDGET = 5 * 1024
NOW = datetime(2026, 12, 12, 9, 30, tzinfo=timezone.utc)
LONG = "Lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor " * 3


class FakeProvider:
    key, name, configured = "tg", "Telegram", True

    async def chats(self, unread_only):
        return [Chat(str(i), f"Person number {i}", unread=3, last=LONG[:60], when=NOW) for i in range(15)]

    async def messages(self, cid, limit=10):
        return "Person", [Message("Someone", LONG[:200], NOW, i % 2 == 0) for i in range(10)]

    async def send(self, cid, text):
        pass

    async def close(self):
        pass


class FakeSpotify:
    authorised = True

    async def now(self):
        return NowPlaying(True, "Song title here", "Artist", "Nokia Portal")

    async def search(self, q, kind):
        return [Item(f"spotify:track:{i:022d}", "A fairly long track title " * 2, "Artist, Other") for i in range(8)]


class FakeThreads:
    configured = True

    async def my_posts(self, limit=10):
        return [Post(str(10**15 + i), LONG[:300], NOW) for i in range(10)]

    async def post(self, pid):
        return Post(pid, LONG[:500], NOW, "me")

    async def replies(self, pid):
        return [Post(str(10**15 + i), LONG[:300], NOW, "friend") for i in range(15)]


class FakeMaps:
    configured, static_enabled = True, True

    async def route(self, a, b, m):
        return Route("0123456789abcdef", Place("Origin place, Kuala Lumpur", 101.6, 3.1),
                     Place("Destination, Petaling Jaya", 101.6, 3.1), "car", 12345, 1500,
                     [Step(f"Turn left onto Jalan Something Panjang {i}", 450, 60) for i in range(25)], [])


@pytest.fixture
def full(client_factory, monkeypatch):
    c = login(client_factory())
    st = c.app.state
    heads = [Headline(LONG[:140], f"https://e.com/{i}", NOW, "") for i in range(10)]

    async def headlines(fid, refresh=False):
        return heads, 0

    async def article(fid, idx):
        from portal.services.news import paginate

        return Article(LONG[:140], "https://e.com/1", paginate(LONG * 30, st.settings.article_page_chars))

    monkeypatch.setattr(st.news, "headlines", headlines)
    monkeypatch.setattr(st.news, "article", article)
    st.messaging = {"tg": FakeProvider()}
    st.spotify = FakeSpotify()
    st.threads = FakeThreads()
    st.maps = FakeMaps()
    return c


PAGES = [
    "/", "/news", "/news/mm", "/news/mm/1", "/news/mm/1?p=2",
    "/upload", "/spotify", "/spotify/search?q=x", "/chat", "/chat/tg",
    "/chat/tg/1", "/maps", "/maps?a=x&b=y", "/maps?a=x&b=y&p=2", "/threads",
    "/threads/1000000000000000",
]


@pytest.mark.parametrize("path", PAGES)
def test_page_budget_and_keys(full, path):
    r = full.get(path)
    assert r.status_code == 200, (path, r.text[:300])
    size = len(r.content)
    assert size < BUDGET, f"{path} is {size} bytes"
    keys = re.findall(r'accesskey="([^"]+)"', r.text)
    assert len(keys) == len(set(keys)), f"duplicate accesskeys on {path}: {keys}"
    assert "0" in keys and "9" in keys  # PANIC and Home on every page
    assert "<script" not in r.text


def test_login_page_budget(client):
    r = client.get("/login")
    assert r.status_code == 200 and len(r.content) < BUDGET


def test_setup_pages_when_unconfigured(authed):
    for path in ("/spotify", "/maps", "/threads", "/chat/tg"):
        r = authed.get(path)
        assert r.status_code == 200 and "not set up" in r.text
