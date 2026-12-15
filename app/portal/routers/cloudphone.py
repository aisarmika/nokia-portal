"""Cloud Phone widget: the live Game Boy.

Widget URL (register it in the Cloud Phone developer portal): https://<domain>/cp/
Not logged in -> the middleware sends you to /login?next=/cp/ first.
"""

import re
from pathlib import Path

from fastapi import APIRouter, Request, WebSocket
from fastapi.responses import JSONResponse, RedirectResponse, Response

from ..templating import render

router = APIRouter(prefix="/cp")
JS = (Path(__file__).resolve().parent.parent / "static" / "cp.js").read_bytes()
HOST_OK = re.compile(r"^[A-Za-z0-9.\-]+(:\d{1,5})?$")


def _csp(request: Request) -> str:
    host = request.headers.get("host", "")
    wss = f" wss://{host}" if HOST_OK.match(host) else ""
    return (
        "default-src 'none'; script-src 'self'; connect-src 'self'" + wss + "; style-src 'unsafe-inline'; "
        "img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )


@router.get("")
async def bare():
    return RedirectResponse("/cp/", status_code=303)


@router.get("/")
async def page(request: Request):
    gb = request.app.state.gameboy
    roms = gb.roms() if gb.available else []
    resp = render(request, "cp.html", title="Game Boy", roms=roms, available=gb.available)
    resp.headers["content-security-policy"] = _csp(request)
    return resp


@router.get("/app.js")
async def script():
    return Response(JS, media_type="text/javascript; charset=utf-8")


@router.get("/ticket")
async def ticket(request: Request):
    """One-time pass for the WebSocket (see WsTickets): this request carries
    the cookie and the phone's IP, so it gets the full session check."""
    return JSONResponse({"t": request.app.state.ws_tickets.issue(request.state.session)})


@router.websocket("/ws")
async def live(websocket: WebSocket, rom: str = "", raw: int = 0):
    # The middleware already checked edge, rate, Origin and the one-time ticket.
    st = websocket.app.state
    gb = st.gameboy
    if not gb.available or rom not in gb.roms():
        await websocket.close(code=1008)
        return
    sess = websocket.state.session
    await websocket.accept()
    await st.gblive.run(websocket, rom, raw=bool(raw), alive=lambda: st.sessions.active(sess))
