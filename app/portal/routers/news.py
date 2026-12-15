import time

from fastapi import APIRouter, Request

from ..services.http import FetchError
from ..templating import error_page, render

router = APIRouter(prefix="/news")


@router.get("")
async def feeds(request: Request):
    return render(request, "news_feeds.html", title="News", feeds=request.app.state.news.feeds)


@router.get("/{fid}")
async def headlines(request: Request, fid: str, r: int = 0):
    news = request.app.state.news
    feed = news.feed(fid)
    if feed is None:
        return error_page(request, "Unknown feed", 404)
    try:
        items, at = await news.headlines(fid, refresh=bool(r))
    except FetchError as e:
        return error_page(request, f"Could not load {feed.name}: {e}", 502)
    age = int((time.time() - at) // 60)
    return render(request, "news_list.html", title=feed.name, feed=feed, items=items, age=age)


@router.get("/{fid}/{n}")
async def article(request: Request, fid: str, n: int, p: int = 1):
    news = request.app.state.news
    feed = news.feed(fid)
    if feed is None:
        return error_page(request, "Unknown feed", 404)
    try:
        art = await news.article(fid, n - 1)
    except KeyError:
        return error_page(request, "Story no longer in the feed", 404)
    except FetchError as e:
        return error_page(request, f"Feed unavailable: {e}", 502)
    p = max(1, min(p, len(art.pages)))
    return render(
        request, "news_article.html", title=art.title[:40], feed=feed, art=art, n=n, p=p,
        pages=len(art.pages), paras=art.pages[p - 1],
    )
