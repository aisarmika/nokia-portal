import logging
import re

from fastapi import APIRouter, Request
from fastapi.responses import Response

from ..services.maps import PROFILES, MapsError
from ..templating import error_page, render

log = logging.getLogger("portal.maps")
router = APIRouter(prefix="/maps")

STEPS_PER_PAGE = 10
KEY = re.compile(r"^[0-9a-f]{16}$")


@router.get("")
async def directions(request: Request, a: str = "", b: str = "", m: str = "car", p: int = 1):
    svc = request.app.state.maps
    if not svc.configured:
        return render(
            request, "setup.html", title="Maps", svc="Maps",
            steps=["Get a free key at openrouteservice.org", "Set PORTAL_ORS_API_KEY in .env and restart"],
        )
    a, b = a.strip()[:100], b.strip()[:100]
    m = m if m in PROFILES else "car"
    route, err = None, ""
    if a and b:
        try:
            route = await svc.route(a, b, m)
        except MapsError as e:
            err = str(e)
    pages = max(1, -(-len(route.steps) // STEPS_PER_PAGE)) if route else 1
    p = max(1, min(p, pages))
    steps = route.steps[(p - 1) * STEPS_PER_PAGE : p * STEPS_PER_PAGE] if route else []
    return render(
        request, "maps.html", title="Maps", a=a, b=b, m=m, modes=list(PROFILES), route=route, err=err,
        steps=steps, first=(p - 1) * STEPS_PER_PAGE + 1, p=p, pages=pages, static=svc.static_enabled,
    )


@router.get("/img/{key}.jpg")
async def image(request: Request, key: str):
    svc = request.app.state.maps
    route = svc.cached_route(key) if KEY.match(key) else None
    if route is None or not svc.static_enabled:
        return Response(status_code=404)
    try:
        jpg = await svc.render(route)
    except Exception as e:
        log.warning("static map failed: %s", e)
        return Response(status_code=502)
    return Response(jpg, media_type="image/jpeg", headers={"Cache-Control": "private, max-age=3600"})
