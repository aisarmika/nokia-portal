"""Jinja2 setup + small helpers shared by every router."""

from __future__ import annotations

import secrets
from datetime import datetime
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.templating import Jinja2Templates
from starlette.datastructures import FormData

MAX_FORM_BYTES = 64 * 1024


def _ctx(request: Request) -> dict:
    sess = getattr(request.state, "session", None)
    tokens = request.app.state.media_tokens
    return {
        "csrf": sess.csrf if sess else "",
        "authed": sess is not None,
        # Fresh single-claim link for the phone's native player (60 s to use).
        "media": tokens.issue,
    }


templates = Jinja2Templates(directory=Path(__file__).parent / "templates", context_processors=[_ctx])
env = templates.env
env.trim_blocks = True
env.lstrip_blocks = True


def _dur(s) -> str:
    if s is None or s == "":
        return "live"
    s = int(s)
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return f"{h}:{m:02d}:{sec:02d}" if h else f"{m}:{sec:02d}"


def _size(n) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit in ("B", "KB") else f"{n:.1f}{unit}"
        n /= 1024
    return ""


def _km(m) -> str:
    m = float(m or 0)
    return f"{m:.0f}m" if m < 1000 else f"{m / 1000:.1f}km"


def _hm(ts) -> str:
    if isinstance(ts, datetime):
        return ts.strftime("%d %b %H:%M")
    return str(ts or "")


_TZ = [None]


def set_tz(name: str) -> None:
    from zoneinfo import ZoneInfo

    _TZ[0] = ZoneInfo(name)


def _ts(t, fmt: str = "%d %b %H:%M") -> str:
    """Unix time -> local time."""
    if not t:
        return "never"
    return datetime.fromtimestamp(float(t), _TZ[0]).strftime(fmt)


def _ymd(v) -> str:
    """'2026-12-11' -> '11 Dec'."""
    try:
        return datetime.strptime(str(v)[:10], "%Y-%m-%d").strftime("%d %b")
    except ValueError:
        return str(v or "")


env.filters.update(dur=_dur, size=_size, km=_km, hm=_hm, ts=_ts, ymd=_ymd)


def render(request: Request, name: str, status: int = 200, **ctx):
    return templates.TemplateResponse(request, name, ctx, status_code=status)


def error_page(request: Request, msg: str, status: int = 400):
    return render(request, "error.html", status=status, title="Error", msg=msg)


async def csrf_form(request: Request) -> FormData:
    """FastAPI dependency: parse a small urlencoded form and verify its CSRF token."""
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > MAX_FORM_BYTES:
        raise HTTPException(413, "Form too large")
    form = await request.form(max_files=0, max_fields=20)
    sess = getattr(request.state, "session", None)
    token = str(form.get("csrf") or "")
    if sess is None or not token or not secrets.compare_digest(token.encode(), sess.csrf.encode()):
        raise HTTPException(403, "Form expired, go back and retry")
    return form


def field(form: FormData, name: str, max_len: int, required: bool = True) -> str:
    v = str(form.get(name) or "").strip()
    if required and not v:
        raise HTTPException(400, f"Missing {name}")
    if len(v) > max_len:
        raise HTTPException(400, f"{name} too long (max {max_len})")
    return v
