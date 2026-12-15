"""Security dashboard: portal log, sessions, scanner watch, homelab health,
security news. (Exploited vulns live in routers/vulns.py.)

Opera's servers can read these pages like any other; nothing here is secret
beyond what Opera already sees (IPs, login times).
"""

import time

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from ..services.seclog import ALERT, LABELS
from ..templating import csrf_form, render

router = APIRouter(prefix="/security")
PER_PAGE = 10


@router.get("")
async def menu(request: Request):
    st = request.app.state
    log = st.seclog
    last = log.last("login")
    day_ago = time.time() - 86400
    alerts = log.count(ALERT - {"panic"}, day_ago)
    level, health = st.health.summary()
    new = st.vulns.new_for_me()
    return render(
        request, "security.html", title="Security",
        login_sub=(f"last login {_fmt(last[0])}" if last else "no logins yet") + f" · {alerts} alerts 24h",
        alerts=alerts, scans=log.today(), health=health, health_level=level,
        vulns_sub=(f"{new} new for your stack" if new else "nothing new for your stack")
        if st.vulns.items else "open to download the list",
        new=new,
    )


def _fmt(t: float) -> str:
    from ..templating import _ts

    return _ts(t, "%d %b %H:%M")


@router.get("/log")
async def portal_log(request: Request, p: int = 1):
    st = request.app.state
    events = st.seclog.newest_events()
    pages = max(1, -(-len(events) // PER_PAGE))
    p = max(1, min(p, pages))
    return render(
        request, "sec_log.html", title="Portal log", p=p, pages=pages, labels=LABELS, alert=ALERT,
        events=events[(p - 1) * PER_PAGE: p * PER_PAGE], sessions=len(st.sessions),
        codes=st.recovery.remaining(),
        locked=st.login_guard.locked_for(request.state.client_ip),
    )


@router.get("/sessions")
async def sessions(request: Request, ok: str = ""):
    st = request.app.state
    me = request.state.session
    return render(request, "sec_sessions.html", title="Sessions", sessions=st.sessions.all()[:8],
                  me=me.sid if me else "", ok=ok)


@router.post("/sessions/end")
async def end_session(request: Request, form=Depends(csrf_form)):
    st = request.app.state
    sid = str(form.get("sid") or "")[:10]
    me = request.state.session
    if st.sessions.revoke_sid(sid):
        st.seclog.event("kill", request.state.client_ip, sid)
        if me is not None and me.sid == sid:
            return RedirectResponse("/login", status_code=303)
        return RedirectResponse("/security/sessions?ok=1", status_code=303)
    return RedirectResponse("/security/sessions", status_code=303)


@router.get("/scans")
async def scans(request: Request, v: str = "ips"):
    log = request.app.state.seclog
    v = v if v in ("ips", "paths", "recent") else "ips"
    return render(
        request, "sec_scans.html", title="Scanner watch", v=v, today=log.today(), days=log.last_days(7),
        ips=log.top_ips(8) if v == "ips" else [], paths=log.top_paths(12) if v == "paths" else [],
        recent=list(reversed(log.recent))[:12] if v == "recent" else [],
        tracked=len(log.ips),
    )


@router.get("/health")
async def health(request: Request, p: int = 1):
    sections, d = request.app.state.health.report()
    split = [sections[:2], sections[2:]] if len(sections) > 2 else [sections]
    p = max(1, min(p, len(split)))
    return render(request, "sec_health.html", title="Homelab health", sections=split[p - 1],
                  at=(d or {}).get("ts"), p=p, pages=len(split))


@router.get("/news")
async def news(request: Request):
    return render(request, "news_feeds.html", title="Security news", feeds=request.app.state.news.security_feeds)
