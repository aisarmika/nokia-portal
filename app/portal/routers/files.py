"""Files to phone: browse data/to-phone on the Pi and download to the Nokia.

The download itself is a single-claim media link (60 s to start, then bound
to the phone's network), like every other media URL.
"""

from urllib.parse import quote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse, PlainTextResponse, RedirectResponse

from ..services.tophone import media_type
from ..templating import csrf_form, error_page, render

router = APIRouter(prefix="/files")
PER_PAGE = 8
GET = "/files/get/"


@router.get("")
async def listing(request: Request, p: int = 1, ok: str = ""):
    tp = request.app.state.tophone
    files = tp.list()
    pages = max(1, -(-len(files) // PER_PAGE))
    p = max(1, min(p, pages))
    return render(request, "files.html", title="Files to phone", files=files[(p - 1) * PER_PAGE: p * PER_PAGE],
                  p=p, pages=pages, count=len(files), total=sum(f.size for f in files), ok=ok)


@router.get("/f")
async def one(request: Request, n: str = ""):
    tp = request.app.state.tophone
    info = tp.info(n)
    if info is None:
        return error_page(request, "File not found (deleted or renamed?)", 404)
    path = GET + n
    href = quote(path) + "?t=" + request.app.state.media_tokens.token(path)
    return render(request, "file.html", title=n[:40], f=info, href=href, kind=media_type(n))


@router.post("/delete")
async def delete(request: Request, form=Depends(csrf_form)):
    name = str(form.get("n") or "")
    if request.app.state.tophone.delete(name):
        return RedirectResponse("/files?ok=1", status_code=303)
    return error_page(request, "Could not delete that file", 404)


@router.get("/get/{name:path}")
async def download(request: Request, name: str):
    # The middleware already checked the single-claim token for this exact path.
    p = request.app.state.tophone.get(name)
    if p is None:
        return PlainTextResponse("Not Found", status_code=404)
    return FileResponse(p, media_type=media_type(name), filename=name, content_disposition_type="attachment")
