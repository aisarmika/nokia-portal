from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from ..services.messaging import CHAT_ID, MAX_REPLY, MessagingError
from ..templating import csrf_form, error_page, field, render

router = APIRouter(prefix="/chat")


def _provider(request: Request, key: str):
    p = request.app.state.messaging.get(key)
    return p if p and p.configured else None


@router.get("")
async def index(request: Request):
    return render(request, "chat.html", title="Messages", providers=list(request.app.state.messaging.values()))


@router.get("/{key}")
async def chats(request: Request, key: str, all: int = 0):
    p = _provider(request, key)
    if p is None:
        return render(
            request, "setup.html", title="Messages", svc=key,
            steps=["Telegram: set PORTAL_TELEGRAM_API_ID/_HASH, then run: docker compose run --rm -it app python -m portal.cli telegram-login",
                   "WhatsApp: docker compose --profile whatsapp up -d, pair via QR, set PORTAL_WHATSAPP_URL"],
        )
    try:
        items = await p.chats(unread_only=not all)
    except MessagingError as e:
        return error_page(request, str(e), 502)
    return render(request, "chat_list.html", title=p.name, p=p, chats=items, all=all)


@router.get("/{key}/{cid}")
async def view(request: Request, key: str, cid: str, sent: int = 0):
    p = _provider(request, key)
    if p is None or not CHAT_ID.match(cid):
        return error_page(request, "Unknown chat", 404)
    try:
        title, msgs = await p.messages(cid)
    except MessagingError as e:
        return error_page(request, str(e), 502)
    return render(request, "chat_view.html", title=title[:30], p=p, cid=cid, msgs=msgs, sent=sent, max_len=MAX_REPLY)


@router.post("/{key}/{cid}")
async def reply(request: Request, key: str, cid: str, form=Depends(csrf_form)):
    p = _provider(request, key)
    if p is None or not CHAT_ID.match(cid):
        return error_page(request, "Unknown chat", 404)
    text = field(form, "text", MAX_REPLY)
    try:
        await p.send(cid, text)
    except MessagingError as e:
        return error_page(request, str(e), 502)
    return RedirectResponse(f"/chat/{key}/{cid}?sent=1", status_code=303)
