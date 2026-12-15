import pytest

from portal.services.news import clean, paginate

FEED = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>
<item><title>First &amp; <b>best</b></title><link>https://example.com/a1</link>
<pubDate>Sat, 12 Dec 2026 01:00:00 GMT</pubDate><description>&lt;p&gt;Sum one&lt;/p&gt;</description></item>
<item><title>Second</title><link>javascript:alert(1)</link></item>
<item><title>Third</title><link>https://example.com/a3</link></item>
</channel></rss>"""

ARTICLE = (
    "<html><head><title>x</title></head><body><nav>menu ads</nav><article><h1>First</h1>"
    + "".join(f"<p>Paragraph {i} " + "lorem ipsum dolor sit amet " * 12 + "</p>" for i in range(12))
    + "</article><footer>tracker</footer></body></html>"
).encode()


@pytest.fixture
def news_client(authed, monkeypatch):
    calls = []

    async def fake_get(url, max_bytes, max_redirects=5):
        calls.append(url)
        return url, FEED if "feed" in url or "rss" in url else ARTICLE

    monkeypatch.setattr(authed.app.state.http, "get_public", fake_get)
    authed.calls = calls
    return authed


def test_clean_and_paginate():
    assert clean("<b>A</b> &amp; B", 50) == "A & B"
    pages = paginate("\n".join(["x" * 500] * 7), 1600)
    assert len(pages) == 3 and all(sum(map(len, p)) <= 1600 for p in pages)
    long = paginate("word " * 1000, 1600)
    assert all(len(p) <= 1600 for pg in long for p in pg)


def test_feed_list(news_client):
    r = news_client.get("/news")
    assert "Malay Mail" in r.text and 'accesskey="1"' in r.text


def test_headlines_and_cache(news_client):
    r = news_client.get("/news/mm")
    assert r.status_code == 200
    assert "First &amp; best" in r.text
    assert "javascript:" not in r.text  # non-http links dropped
    news_client.get("/news/mm")
    assert len(news_client.calls) == 1  # cached
    news_client.get("/news/mm?r=1")
    assert len(news_client.calls) == 2


def test_article_paginated(news_client):
    r = news_client.get("/news/mm/1")
    assert r.status_code == 200
    assert "Paragraph 0" in r.text and "tracker" not in r.text
    assert 'accesskey="#"' in r.text
    r2 = news_client.get("/news/mm/1?p=2")
    assert "Paragraph 0" not in r2.text and 'accesskey="*"' in r2.text


def test_unknown_feed(news_client):
    assert news_client.get("/news/nope").status_code == 404
    assert news_client.get("/news/mm/99").status_code == 404
