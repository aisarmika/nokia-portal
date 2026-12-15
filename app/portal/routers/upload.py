import logging
import secrets

from fastapi import APIRouter, Request
from python_multipart.exceptions import MultipartParseError
from python_multipart.multipart import parse_options_header
from starlette.concurrency import run_in_threadpool

from ..services.uploads import UploadError, UploadReceiver
from ..templating import error_page, render

log = logging.getLogger("portal.upload")
router = APIRouter(prefix="/upload")

MULTIPART_OVERHEAD = 16 * 1024


@router.get("")
async def form(request: Request):
    s = request.app.state.settings
    return render(request, "upload.html", title="Upload", max_mb=s.upload_max_mb, recent=request.app.state.uploads.recent())


@router.post("")
async def receive(request: Request):
    s = request.app.state.settings
    store = request.app.state.uploads
    sess = request.state.session
    limit = s.upload_max_bytes + MULTIPART_OVERHEAD

    ctype, opts = parse_options_header(request.headers.get("content-type", ""))
    if ctype != b"multipart/form-data" or not opts.get(b"boundary"):
        return error_page(request, "Expected a file upload form", 400)
    cl = request.headers.get("content-length", "")
    if cl.isdigit() and int(cl) > limit:
        return error_page(request, f"File too large (max {s.upload_max_mb} MB)", 413)
    if not store.has_room(int(cl) if cl.isdigit() else s.upload_max_bytes):
        return error_page(request, "Server disk is nearly full", 507)

    rx = UploadReceiver(opts[b"boundary"], s.upload_dir, lambda tok: bool(tok) and secrets.compare_digest(tok.encode(), sess.csrf.encode()))
    total = 0
    try:
        async for chunk in request.stream():
            total += len(chunk)
            if total > limit:
                raise UploadError(413, f"File too large (max {s.upload_max_mb} MB)")
            await run_in_threadpool(rx.feed, chunk)
        received = await run_in_threadpool(rx.finish)
        stored = await store.store(received)  # strips EXIF/metadata, then commits
    except UploadError as e:
        rx.abort()
        log.info("upload rejected from %s: %s", request.state.client_ip, e.msg)
        return error_page(request, e.msg, e.status)
    except MultipartParseError:
        rx.abort()
        return error_page(request, "Malformed upload", 400)
    except BaseException:
        rx.abort()
        raise
    log.info("stored upload %s (%s, %d bytes)", stored.rel, stored.mime, stored.size)
    return render(request, "upload_done.html", title="Uploaded", f=stored)
