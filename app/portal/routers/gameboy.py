"""Game Boy: /gb shows the screen; every key is a plain link with a one-time
nonce, so Opera re-fetching a page never presses a button twice."""

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse, Response

from ..templating import error_page, render

router = APIRouter(prefix="/gb")


@router.get("")
async def play(request: Request, rom: str = "", s: str = "", n: str = ""):
    gb = request.app.state.gameboy
    if not gb.available:
        return error_page(request, "Game Boy player is not installed on the Pi (pip package pyboy).", 503)
    roms = gb.roms()
    if not roms:
        return render(request, "gb_setup.html", title="Game Boy", rom_dir="data/roms")
    if not rom:
        if len(roms) > 1:  # always let you choose; the loaded one is marked
            current = gb.game.name if gb.game is not None else ""
            return render(request, "gb_list.html", title="Game Boy", roms=roms, current=current)
        rom = roms[0]
    if rom not in roms:
        return error_page(request, "Game not found", 404)
    try:
        g = await gb.play(rom, s[:100], n[:20])
    except Exception:
        return error_page(request, "The game could not start (bad ROM file?)", 500)
    return render(request, "gb.html", title=rom[:30], g=g, many=len(roms) > 1)


@router.get("/type")
async def type_moves(request: Request, rom: str = ""):
    g = request.app.state.gameboy.game
    if g is None or g.name != rom:
        return RedirectResponse("/gb", status_code=303)
    return render(request, "gb_type.html", title="Type moves", g=g)


@router.get("/screen.png")
async def screen(request: Request, rom: str = ""):
    png = request.app.state.gameboy.frame(rom)
    if png is None:
        return Response(status_code=404)
    return Response(png, media_type="image/png")
