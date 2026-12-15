from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from ..services.threads import MAX_POST, POST_ID, ThreadsError
from ..templating import csrf_form, error_page, field, render

router = APIRouter(prefix="/threads")


def _setup(request: Request):
    return render(
        request, "setup.html", title="Threads", svc="Threads",
        steps=[
            "Create a Meta app with the Threads use case.",
            "Scopes: threads_basic, threads_content_publish, threads_read_replies, threads_manage_replies.",
            "Put a long-lived token in PORTAL_THREADS_ACCESS_TOKEN. It auto-refreshes.",
        ],
    )


@router.get("")
async def index(request: Request, ok: int = 0):
    svc = request.app.state.threads
    if not svc.configured:
        return _setup(request)
    try:
        posts = await svc.my_posts()
    except ThreadsError as e:
        return error_page(request, f"Threads: {e}", 502)
    return render(request, "threads.html", title="Threads", posts=posts, ok=ok, max_len=MAX_POST)


@router.post("")
async def publish(request: Request, form=Depends(csrf_form)):
    svc = request.app.state.threads
    if not svc.configured:
        return _setup(request)
    text = field(form, "text", MAX_POST)
    try:
        await svc.publish(text)
    except ThreadsError as e:
        return error_page(request, f"Not posted: {e}", 502)
    return RedirectResponse("/threads?ok=1", status_code=303)


@router.get("/{pid}")
async def post(request: Request, pid: str, ok: int = 0):
    svc = request.app.state.threads
    if not svc.configured:
        return _setup(request)
    if not POST_ID.match(pid):
        return error_page(request, "Bad post id", 404)
    try:
        p = await svc.post(pid)
        replies = await svc.replies(pid)
    except ThreadsError as e:
        return error_page(request, f"Threads: {e}", 502)
    return render(request, "threads_post.html", title="Post", post=p, replies=replies, ok=ok, max_len=MAX_POST)


@router.post("/{pid}")
async def reply(request: Request, pid: str, form=Depends(csrf_form)):
    svc = request.app.state.threads
    if not svc.configured:
        return _setup(request)
    if not POST_ID.match(pid):
        return error_page(request, "Bad post id", 404)
    text = field(form, "text", MAX_POST)
    try:
        await svc.publish(text, reply_to=pid)
    except ThreadsError as e:
        return error_page(request, f"Not posted: {e}", 502)
    return RedirectResponse(f"/threads/{pid}?ok=1", status_code=303)
