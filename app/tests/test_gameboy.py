import io
import re

import pytest
from conftest import login

from gbrom import build

pytest.importorskip("pyboy")


@pytest.fixture
def gb(client_factory, tmp_path):
    roms = tmp_path / "data" / "roms"
    roms.mkdir(parents=True)
    (roms / "test.gb").write_bytes(build())
    return login(client_factory())


def keys(html: str) -> dict[str, str]:
    """Links by label, plus 'form' = the typed-moves URL prefix when the box is on the page."""
    links = {label: href.replace("&amp;", "&") for href, label in re.findall(r'<a (?:class="k" )?href="(/[^"]*)">([^<]+)', html)}
    rom = re.search(r'name="rom" value="([^"]+)"', html)
    n = re.search(r'name="n" value="([^"]+)"', html)
    if rom and n:
        links["form"] = f"/gb?rom={rom.group(1)}&n={n.group(1)}&s="
    return links


def typed(c, html: str) -> str:
    return keys(c.get(keys(html)["Type"]).text)["form"]


def screen(c, html: str) -> bytes:
    m = re.search(r'<img src="([^"]+)"', html)
    assert m is not None
    src = m.group(1).replace("&amp;", "&")
    r = c.get(src)
    assert r.status_code == 200 and r.headers["content-type"] == "image/png"
    assert len(r.content) < 4 * 1024
    from PIL import Image

    img = Image.open(io.BytesIO(r.content))
    assert img.size == (240, 216)
    return img.convert("RGB").tobytes()  # pixels: PNG palette order may vary


def test_no_roms_setup_and_no_menu(authed):
    assert "Game Boy" not in authed.get("/").text
    r = authed.get("/gb")
    assert r.status_code == 200 and "data/roms" in r.text


def test_play_press_and_stale_link(gb):
    assert "/gb" in gb.get("/").text
    r = gb.get("/gb")
    assert r.status_code == 200 and len(r.content) < 5 * 1024
    k = keys(r.text)
    assert {"A", "B", "↑", "↓", "←", "→", "Start", "Sel", "Wait", "×4", "Type", "Home"} <= set(k)
    # screen + 2 rows of buttons must fit the display: no title bar, no box, no footer
    assert "<h1>" not in r.text and "<form" not in r.text and "PANIC" not in r.text
    before = screen(gb, r.text)
    r = gb.get(k["Wait"])  # booted into the game: waiting changes nothing
    assert screen(gb, r.text) == before
    k = keys(r.text)

    r2 = gb.get(k["→"])  # right: the line scrolls
    after = screen(gb, r2.text)
    assert after != before
    presses = gb.app.state.gameboy.game.presses

    r3 = gb.get(k["→"])  # Opera re-sending the old link: no second press
    assert gb.app.state.gameboy.game.presses == presses
    assert screen(gb, r3.text) == after


def test_typed_sequence_and_x4(gb, client_factory, tmp_path):
    r = gb.get(typed(gb, gb.get("/gb").text) + "6 6-6x6")  # junk the phone might add is ignored
    four = screen(gb, r.text)
    assert gb.app.state.gameboy.game.last == "6666"  # the Type box is refilled with it
    assert gb.app.state.gameboy.game.presses == 1

    # four single → presses land on the same picture as typing 6666
    roms2 = tmp_path / "two"
    other = client_factory(data_dir=roms2)
    (roms2 / "roms").mkdir(parents=True)
    (roms2 / "roms" / "test.gb").write_bytes(build())
    login(other)
    k = keys(other.get("/gb").text)
    for _ in range(4):
        k = keys(other.get(k["→"]).text)
    assert screen(other, other.get("/gb").text) == four
    assert k["×4"].endswith("s=6666")  # ×4 repeats the last single move

    assert len(gb.get(typed(gb, r.text) + "5" * 50).text) > 0  # capped, not an error


def test_type_page_without_game_goes_back(gb):
    assert gb.get("/gb/type?rom=test.gb").status_code == 303  # nothing loaded yet
    gb.get("/gb")
    r = gb.get("/gb/type?rom=test.gb")
    assert r.status_code == 200 and 'type="tel"' in r.text and "PANIC" in r.text


def test_state_survives_restart(gb, tmp_path):
    k = keys(gb.get("/gb").text)
    moved = screen(gb, gb.get(k["↓"]).text)
    st = gb.app.state.gameboy
    st.shutdown()
    assert (tmp_path / "data" / "gb" / "test.state").exists()
    assert st.game is None
    assert screen(gb, gb.get("/gb").text) == moved  # reloaded where we left off


def test_bad_rom_name_and_needs_login(gb, client_factory):
    assert gb.get("/gb?rom=../sessions.json").status_code == 404
    assert gb.get("/gb/screen.png?rom=nope.gb").status_code == 404
    anon = client_factory()
    assert anon.get("/gb").status_code == 404
    assert anon.get("/gb/screen.png?rom=test.gb").status_code == 404


def test_state_saved_after_pause_not_every_press(gb, tmp_path):
    import asyncio

    state = tmp_path / "data" / "gb" / "test.state"
    k = keys(gb.get("/gb").text)
    gb.get(k["→"])
    svc = gb.app.state.gameboy
    assert not state.exists() and svc.game.dirty  # a press never waits for the 0.5 s save
    asyncio.run(svc.idle_check())
    assert not state.exists()  # still playing
    svc.game.used -= 10  # 10 s without a press
    asyncio.run(svc.idle_check())
    assert state.exists() and not svc.game.dirty and svc.game is not None


def test_two_games_always_shows_list(gb, tmp_path):
    (tmp_path / "data" / "roms" / "other.gb").write_bytes(build())
    k = keys(gb.get("/gb").text)
    assert set(k) >= {"test", "other"}
    gb.get(k["test"])  # load one ...
    r = gb.get("/gb")  # ... the home menu link still lets you choose
    assert "other" in keys(r.text) and "playing now" in r.text
    r = gb.get(keys(r.text)["other"])
    assert gb.app.state.gameboy.game.name == "other.gb" and "<img" in r.text
