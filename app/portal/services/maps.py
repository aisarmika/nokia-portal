"""Point-to-point text directions via OpenRouteService (+ optional 240x240 map).

The Nokia 3210 4G has no GPS, so origin and destination are typed place names.
Static map tiles come from an OSM-compatible tile server; with the public
tile.openstreetmap.org you MUST set PORTAL_MAPS_TILE_USER_AGENT (tile policy).
"""

from __future__ import annotations

import hashlib
import io
import logging
import math
import time
from collections import OrderedDict
from dataclasses import dataclass

import httpx
from starlette.concurrency import run_in_threadpool

from ..config import Settings

log = logging.getLogger("portal.maps")

ORS = "https://api.openrouteservice.org"
PROFILES = {"car": "driving-car", "walk": "foot-walking", "bike": "cycling-regular"}


class MapsError(Exception):
    pass


@dataclass
class Place:
    label: str
    lon: float
    lat: float


@dataclass
class Step:
    text: str
    distance: float
    duration: float


@dataclass
class Route:
    key: str
    origin: Place
    dest: Place
    mode: str
    distance: float
    duration: float
    steps: list[Step]
    coords: list[tuple[float, float]]


class MapsService:
    def __init__(self, settings: Settings):
        self.s = settings
        self.http = httpx.AsyncClient(timeout=15, headers={"User-Agent": "PiPortal/1.0"})
        self._routes: OrderedDict[str, Route] = OrderedDict()
        self.tile_dir = settings.cache_dir / "tiles"

    @property
    def configured(self) -> bool:
        return bool(self.s.ors_api_key)

    @property
    def static_enabled(self) -> bool:
        return self.s.maps_static and bool(self.s.maps_tile_user_agent)

    async def geocode(self, text: str) -> Place:
        params = {"api_key": self.s.ors_api_key, "text": text, "size": 1}
        if self.s.maps_country:
            params["boundary.country"] = self.s.maps_country
        try:
            r = await self.http.get(f"{ORS}/geocode/search", params=params)
            r.raise_for_status()
            feats = r.json().get("features") or []
        except (httpx.HTTPError, ValueError) as e:
            raise MapsError(f"geocoder error ({type(e).__name__})") from e
        if not feats:
            raise MapsError(f"Place not found: {text}")
        lon, lat = feats[0]["geometry"]["coordinates"][:2]
        return Place(feats[0]["properties"].get("label", text)[:80], float(lon), float(lat))

    async def route(self, origin: str, dest: str, mode: str) -> Route:
        if not self.configured:
            raise MapsError("Maps not configured")
        key = hashlib.sha256(f"{origin}|{dest}|{mode}".lower().encode()).hexdigest()[:16]
        if key in self._routes:
            return self._routes[key]
        a = await self.geocode(origin)
        b = await self.geocode(dest)
        try:
            r = await self.http.post(
                f"{ORS}/v2/directions/{PROFILES[mode]}/geojson",
                headers={"Authorization": self.s.ors_api_key},
                json={"coordinates": [[a.lon, a.lat], [b.lon, b.lat]], "instructions": True, "language": "en"},
            )
            if r.status_code >= 400:
                msg = (r.json().get("error") or {}).get("message") if r.headers.get("content-type", "").startswith("application/json") else None
                raise MapsError(msg or f"routing error HTTP {r.status_code}")
            feat = r.json()["features"][0]
        except (httpx.HTTPError, ValueError, KeyError, IndexError) as e:
            raise MapsError(f"routing error ({type(e).__name__})") from e
        props = feat["properties"]
        steps = [
            Step(st.get("instruction", "")[:140], st.get("distance", 0), st.get("duration", 0))
            for seg in props.get("segments", [])
            for st in seg.get("steps", [])
        ]
        route = Route(
            key=key,
            origin=a,
            dest=b,
            mode=mode,
            distance=props.get("summary", {}).get("distance", 0),
            duration=props.get("summary", {}).get("duration", 0),
            steps=steps,
            coords=[tuple(c[:2]) for c in feat["geometry"]["coordinates"]],
        )
        self._routes[key] = route
        while len(self._routes) > 20:
            self._routes.popitem(last=False)
        return route

    def cached_route(self, key: str) -> Route | None:
        return self._routes.get(key)

    # ---- static map ------------------------------------------------------------------
    async def _tile(self, z: int, x: int, y: int) -> bytes:
        p = self.tile_dir / str(z) / str(x) / f"{y}.png"
        if p.is_file() and time.time() - p.stat().st_mtime < 7 * 86400:
            return p.read_bytes()
        url = self.s.maps_tile_url.format(z=z, x=x, y=y)
        r = await self.http.get(url, headers={"User-Agent": self.s.maps_tile_user_agent})
        r.raise_for_status()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(r.content)
        return r.content

    async def render(self, route: Route, size: int = 240) -> bytes:
        if not self.static_enabled:
            raise MapsError("static maps disabled")
        lons = [c[0] for c in route.coords] or [route.origin.lon]
        lats = [c[1] for c in route.coords] or [route.origin.lat]
        for z in range(17, 2, -1):
            x0, y0 = _px(min(lons), max(lats), z)
            x1, y1 = _px(max(lons), min(lats), z)
            if max(x1 - x0, y1 - y0) * 1.2 <= 700:
                break
        side = max(x1 - x0, y1 - y0, 160) * 1.2
        cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
        left, top = cx - side / 2, cy - side / 2
        tx0, ty0 = int(left // 256), int(top // 256)
        tx1, ty1 = int((left + side) // 256), int((top + side) // 256)
        tiles = {}
        for tx in range(tx0, tx1 + 1):
            for ty in range(ty0, ty1 + 1):
                tiles[(tx, ty)] = await self._tile(z, tx % (2**z), ty)
        pts = [_px(lon, lat, z) for lon, lat in route.coords]
        return await run_in_threadpool(_compose, tiles, tx0, ty0, tx1, ty1, left, top, side, pts, size)


def _px(lon: float, lat: float, z: int) -> tuple[float, float]:
    n = 256 * 2**z
    lat = max(min(lat, 85.0511), -85.0511)
    x = (lon + 180) / 360 * n
    y = (1 - math.asinh(math.tan(math.radians(lat))) / math.pi) / 2 * n
    return x, y


def _compose(tiles, tx0, ty0, tx1, ty1, left, top, side, pts, size) -> bytes:
    from PIL import Image, ImageDraw

    canvas = Image.new("RGB", ((tx1 - tx0 + 1) * 256, (ty1 - ty0 + 1) * 256), "white")
    for (tx, ty), data in tiles.items():
        canvas.paste(Image.open(io.BytesIO(data)).convert("RGB"), ((tx - tx0) * 256, (ty - ty0) * 256))
    ox, oy = tx0 * 256, ty0 * 256
    local = [(x - ox, y - oy) for x, y in pts]
    d = ImageDraw.Draw(canvas)
    w = max(3, int(side / size * 3))
    if len(local) > 1:
        d.line(local, fill=(200, 0, 0), width=w, joint="curve")
    for (x, y), col in ((local[0], (0, 150, 0)), (local[-1], (0, 0, 200))):
        r = w * 2
        d.ellipse((x - r, y - r, x + r, y + r), fill=col, outline="white")
    crop = canvas.crop((int(left - ox), int(top - oy), int(left - ox + side), int(top - oy + side)))
    out = io.BytesIO()
    crop.resize((size, size), Image.LANCZOS).save(out, "JPEG", quality=55, optimize=True)
    return out.getvalue()
