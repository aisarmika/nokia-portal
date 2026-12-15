import time

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

from ..services.seclog import ALERT
from ..templating import render

router = APIRouter()

def _on(svc) -> bool:
    return bool(getattr(svc, "configured", False))


def _security_sub(st) -> str:
    alerts = st.seclog.count(ALERT - {"panic"}, time.time() - 86400)
    level, health = st.health.summary()
    new = st.vulns.new_for_me() if st.vulns.items else 0
    parts = [f"{alerts} alerts" if alerts else "", "lab " + health if level != "ok" else "",
             f"{new} new vulns" if new else ""]
    return " · ".join(p for p in parts if p) or "all quiet"


def menu(st) -> list[tuple[str, str, str]]:
    """Only modules that are set up. The others keep their routes (with setup
    instructions) but stay off the home screen."""
    items = [("/news", "News", ""), ("/files", "Files to phone", ""), ("/upload", "Send photo/video to Pi", ""),
             ("/security", "Security", _security_sub(st))]
    if _on(st.spotify):
        items.append(("/spotify", "Spotify remote", ""))
    if any(_on(p) for p in st.messaging.values()):
        items.append(("/chat", "Messages", ""))
    if _on(st.maps):
        items.append(("/maps", "Maps", ""))
    if _on(st.threads):
        items.append(("/threads", "Threads", ""))
    if _on(st.gameboy):
        items.append(("/gb", "Game Boy", ""))
    return items


@router.get("/")
async def home(request: Request):
    return render(request, "home.html", title="Portal", menu=menu(request.app.state))


@router.get("/healthz", include_in_schema=False)
async def healthz():
    return PlainTextResponse("ok")
