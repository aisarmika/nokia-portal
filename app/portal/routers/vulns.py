"""Security -> Exploited vulns (CISA KEV matched to your stack) + CVE lookup."""

import re

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from ..services.http import FetchError
from ..services.vulns import CVE_RE
from ..templating import error_page, render

router = APIRouter(prefix="/security/vulns")
PER_PAGE = 8


async def _ready(request: Request):
    try:
        await request.app.state.vulns.ensure()
        return None
    except FetchError as e:
        return error_page(request, f"Could not download the CISA list: {e}", 502)


@router.get("")
async def overview(request: Request):
    if (err := await _ready(request)) is not None:
        return err
    vs = request.app.state.vulns
    mine = vs.mine()
    week = {v.cve for v in vs.recent(7)}
    return render(
        request, "vulns.html", title="Exploited vulns", version=vs.version, fetched=vs.fetched,
        total=len(vs.items), mine=len(mine), mine_week=sum(v.cve in week for v in mine),
        all_week=len(week), new=vs.new_for_me(), groups=len(vs.stack),
    )


def _page(request: Request, items, title: str, base: str, p: int, show_group: bool):
    vs = request.app.state.vulns
    pages = max(1, -(-len(items) // PER_PAGE))
    p = max(1, min(p, pages))
    rows = [(v, (vs.match(v) or ("", ""))[0] if show_group else "") for v in items[(p - 1) * PER_PAGE: p * PER_PAGE]]
    return render(request, "vulns_list.html", title=title, rows=rows, p=p, pages=pages, base=base,
                  seen=vs.seen(), offset=(p - 1) * PER_PAGE)


@router.get("/mine")
async def mine(request: Request, p: int = 1):
    if (err := await _ready(request)) is not None:
        return err
    vs = request.app.state.vulns
    resp = _page(request, vs.mine(), "Your stack", "/security/vulns/mine?", p, True)
    if p == 1:
        vs.mark_seen()
    return resp


@router.get("/new")
async def new(request: Request, p: int = 1):
    if (err := await _ready(request)) is not None:
        return err
    return _page(request, request.app.state.vulns.recent(30), "All new (30 days)", "/security/vulns/new?", p, True)


@router.get("/stack")
async def stack(request: Request, p: int = 1):
    groups = list(request.app.state.vulns.stack.items())
    p = max(1, min(p, len(groups) or 1))
    return render(request, "vulns_stack.html", title="Your stack", groups=groups[(p - 1) * 4: p * 4],
                  p=p, pages=-(-len(groups) // 4) or 1)


@router.get("/lookup")
async def lookup(request: Request, q: str = ""):
    nums = re.findall(r"\d+", q[:40])
    if len(nums) == 1 and len(nums[0]) >= 8:
        nums = [nums[0][:4], nums[0][4:]]
    cve = f"CVE-{nums[0]}-{nums[1]}" if len(nums) == 2 else ""
    if not CVE_RE.match(cve):
        return error_page(request, "Type a CVE ID, e.g. 2024-3094", 400)
    return RedirectResponse(f"/security/vulns/cve/{cve}", status_code=303)


@router.get("/cve/{cve}")
async def detail(request: Request, cve: str):
    cve = cve.upper()
    if not CVE_RE.match(cve):
        return error_page(request, "Not a CVE ID", 404)
    vs = request.app.state.vulns
    try:
        await vs.ensure()
    except FetchError:
        pass  # still show NVD/EPSS
    v = vs.get(cve)
    epss = await vs.epss(cve)
    nvd = await vs.nvd(cve)
    if v is None and nvd is None and epss is None:
        return error_page(request, f"{cve}: not found (or NVD/EPSS unreachable)", 404)
    return render(request, "vuln.html", title=cve, cve=cve, v=v, epss=epss, nvd=nvd,
                  group=(vs.match(v) or ("", ""))[0] if v else "")
