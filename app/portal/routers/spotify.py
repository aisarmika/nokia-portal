import logging

import httpx
from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response, StreamingResponse
from starlette.background import BackgroundTask

from ..services.spotify import NotConfigured
from ..templating import csrf_form, error_page, field, render

log = logging.getLogger("portal.spotify")
router = APIRouter(prefix="/spotify")

KINDS = {"track": "Tracks", "playlist": "Playlists", "album": "Albums"}
CMDS = {"pause", "resume", "next", "prev", "here"}


def _setup(request: Request):
    return render(
        request, "setup.html", title="Spotify", svc="Spotify",
        steps=[
            "Create an app at developer.spotify.com (Premium account).",
            "Set PORTAL_SPOTIFY_CLIENT_ID / _SECRET in .env.",
            "Run: docker compose run --rm -it app python -m portal.cli spotify-login",
            "Start: docker compose --profile spotify up -d",
        ],
    )


async def _guard(request: Request, coro):
    try:
        return await coro, None
    except NotConfigured:
        return None, "setup"
    except Exception as e:  # spotipy raises SpotifyException / requests errors
        log.warning("spotify error: %s", e)
        return None, str(getattr(e, "msg", None) or e)[:160]


@router.get("")
async def index(request: Request, ok: str = ""):
    svc = request.app.state.spotify
    if not svc.authorised:
        return _setup(request)
    now, err = await _guard(request, svc.now())
    if err == "setup":
        return _setup(request)
    return render(request, "spotify.html", title="Spotify", now=now, err=err, ok=ok[:60])


@router.get("/search")
async def search(request: Request, q: str = "", t: str = "track"):
    svc = request.app.state.spotify
    if not svc.authorised:
        return _setup(request)
    t = t if t in KINDS else "track"
    items, err = ([], None)
    if q.strip():
        items, err = await _guard(request, svc.search(q.strip()[:80], t))
    return render(request, "spotify_search.html", title="Spotify search", q=q[:80], t=t, kinds=KINDS, items=items or [], err=err)


@router.post("/play")
async def play(request: Request, form=Depends(csrf_form)):
    uri = field(form, "uri", 120)
    if not uri.startswith(("spotify:track:", "spotify:playlist:", "spotify:album:")):
        return error_page(request, "Bad item")
    _, err = await _guard(request, request.app.state.spotify.play(uri))
    if err:
        return error_page(request, err, 502)
    return RedirectResponse("/spotify?ok=Playing", status_code=303)


@router.post("/cmd")
async def cmd(request: Request, form=Depends(csrf_form)):
    c = field(form, "c", 10)
    if c not in CMDS:
        return error_page(request, "Bad command")
    _, err = await _guard(request, request.app.state.spotify.cmd(c))
    if err:
        return error_page(request, err, 502)
    return RedirectResponse(f"/spotify?ok={c}", status_code=303)


@router.api_route("/stream.mp3", methods=["GET", "HEAD"])
async def listen(request: Request):
    """Relay the private Icecast mount straight to the phone's native player
    (single-claim link, no cookie). Panic cuts it."""
    if request.method == "HEAD":
        return Response(media_type="audio/mpeg")
    s = request.app.state.settings
    client = httpx.AsyncClient(timeout=httpx.Timeout(10.0, read=None))
    try:
        upstream = await client.send(client.build_request("GET", s.icecast_stream_url), stream=True)
    except httpx.HTTPError:
        await client.aclose()
        return Response("Spotify stream offline", status_code=502)
    if upstream.status_code != 200:
        await upstream.aclose()
        await client.aclose()
        return Response("Nothing playing (start playback first)", status_code=502)

    media = request.app.state.media

    async def close():
        media.unregister_live(close)
        await upstream.aclose()
        await client.aclose()

    media.register_live(close)

    async def body():
        try:
            async for chunk in upstream.aiter_raw():
                yield chunk
        finally:
            await close()

    return StreamingResponse(body(), media_type="audio/mpeg", background=BackgroundTask(close))

