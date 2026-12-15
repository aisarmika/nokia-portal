"""TOTP login, Tier-2 step-up, and the Panic kill switch.

No secret ever appears in a URL. The 6-digit code travels in a POST body that
Opera's proxy can see, but it is single-use (replay-protected) and expires
within ~30-90 s. A 10-digit one-time backup code works instead of the TOTP
code (for when the authenticator phone isn't at hand).
"""

import logging
import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse

from ..templating import MAX_FORM_BYTES, csrf_form, render

log = logging.getLogger("portal.security")
router = APIRouter()

SAFE_NEXT = re.compile(r"^/[A-Za-z0-9/_.-]{0,100}$")


def safe_next(v: str | None) -> str:
    v = v or "/"
    return v if SAFE_NEXT.match(v) and ".." not in v and not v.startswith("//") else "/"


async def _small_form(request: Request):
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > MAX_FORM_BYTES:
        raise HTTPException(413, "Form too large")
    return await request.form(max_files=0, max_fields=5)


def _check_code(request: Request, code: str, mode: str, nxt: str):
    """Returns None on success, else the response to send."""
    st = request.app.state
    ip = request.state.client_ip
    locked = st.login_guard.locked_for(ip)
    if locked:
        return render(request, "login.html", status=429, title="Locked", mode=mode, next=nxt,
                      err=f"Too many wrong codes. Try again in {locked // 60 + 1} min.")
    digits = "".join(ch for ch in code if ch.isdigit())
    if len(digits) > 6:
        remaining = st.recovery.use(digits)
        if remaining is not None:
            st.login_guard.success(ip)
            log.warning("BACKUP CODE used (%s) from %s: %d left", mode, ip, remaining)
            st.seclog.event("backup", ip, f"{mode}, {remaining} left")
            return None
        ok = False
    else:
        ok = st.totp.verify(code)
    if not ok:
        left = st.login_guard.fail(ip)
        log.warning("wrong/reused TOTP (%s) from %s, %d tries left", mode, ip, left)
        st.seclog.event("lockout" if not left else "login_fail", ip, mode)
        err = f"Wrong or already-used code. {left} tries left." if left else "Locked for 15 min."
        return render(request, "login.html", status=401, title="Log in", mode=mode, next=nxt, err=err)
    st.login_guard.success(ip)
    return None


@router.get("/login")
async def login_form(request: Request, next: str = "/"):
    if request.state.session is not None:
        return RedirectResponse(safe_next(next), status_code=303)
    return render(request, "login.html", title="Log in", mode="login", next=safe_next(next), err="")


@router.post("/login")
async def login(request: Request):
    form = await _small_form(request)
    nxt = safe_next(str(form.get("next") or "/"))
    fail = _check_code(request, str(form.get("code") or ""), "login", nxt)
    if fail is not None:
        return fail
    st = request.app.state
    s = st.settings
    if request.state.session is not None:  # never reuse a session ID across logins
        st.sessions.revoke(request.state.session)
    ip = request.state.client_ip
    token, _ = st.sessions.create(request.state.binding, ip=ip, ua=request.headers.get("user-agent", ""))
    st.seclog.event("login", ip)
    log.info("login ok from %s (%d active sessions)", request.state.client_ip, len(st.sessions))
    resp = RedirectResponse(nxt, status_code=303)
    resp.set_cookie(s.cookie_name, token, max_age=s.session_ttl_s, httponly=True,
                    secure=s.cookie_secure, samesite="strict", path="/")
    return resp


@router.get("/login/step-up")
async def stepup_form(request: Request, next: str = "/"):
    return render(request, "login.html", title="Confirm", mode="stepup", next=safe_next(next), err="")


@router.post("/login/step-up")
async def stepup(request: Request, form=Depends(csrf_form)):
    nxt = safe_next(str(form.get("next") or "/"))
    fail = _check_code(request, str(form.get("code") or ""), "stepup", nxt)
    if fail is not None:
        return fail
    request.app.state.sessions.mark_stepped_up(request.state.session)
    request.app.state.seclog.event("stepup", request.state.client_ip)
    return RedirectResponse(nxt, status_code=303)


@router.post("/panic")
async def panic(request: Request, form=Depends(csrf_form)):
    """Kill every session, every media link and every running stream."""
    st = request.app.state
    await st.panic(f"button from {request.state.client_ip}")
    s = st.settings
    request.state.session = None  # render as logged out
    resp = render(request, "panic.html", title="Locked down")
    resp.delete_cookie(s.cookie_name, path="/", secure=s.cookie_secure, httponly=True, samesite="strict")
    return resp
