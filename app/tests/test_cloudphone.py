"""Cloud Phone widget: edge rules for CloudMosa's servers, the /cp page, and
the live Game Boy WebSocket (frames, keys, 2x speed, pause, take-over, kill)."""

import time

import anyio
import pytest
from conftest import PHONE_IP, login
from starlette.websockets import WebSocketDisconnect

from gbrom import build

pytest.importorskip("pyboy")

from portal.services import gblive  # noqa: E402
from portal.services.gblive import decode_frame, encode_frame  # noqa: E402

CP_IP = "203.116.120.7"  # CloudMosa Singapore
CP_UA = ("Mozilla/5.0 (Cloud Phone; Nokia 3210 4G) AppleWebKit/537.36 (KHTML like Gecko) "
         "Chrome/128.0.6613.170 Mobile Safari/537.36 Puffin/128.0.1.59191FP")
WS = "wss://testserver/cp/ws?rom=test.gb"
ORIGIN = {"origin": "https://testserver"}


def cp(phone=PHONE_IP, peer=CP_IP):
    """Headers as Caddy forwards a Cloud Phone request."""
    return {"x-forwarded-for": peer, "x-orig-forwarded-for": phone, "user-agent": CP_UA}


def recv(ws, timeout=5.0):
    """Next message, or fail (the test client's receive() has no timeout)."""
    async def get():
        with anyio.fail_after(timeout):
            return await ws._send_rx.receive()
    return ws.portal.call(get)


def next_text(ws, want=None, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        m = recv(ws, end - time.monotonic())
        if m["type"] == "websocket.close":
            raise WebSocketDisconnect(m.get("code", 1000))
        if m.get("text") is not None and (want is None or m["text"] == want):
            return m["text"]
    raise AssertionError(f"no text {want!r}")


def next_frame(ws, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        m = recv(ws, end - time.monotonic())
        if m["type"] == "websocket.close":
            raise WebSocketDisconnect(m.get("code", 1000))
        if m.get("bytes"):
            return m["bytes"]
    raise AssertionError("no frame")


def live(c, extra=""):
    """WS URL with a fresh one-time ticket (what the page's script does)."""
    t = c.get("/cp/ticket", headers=cp()).json()["t"]
    return f"{WS}&t={t}{extra}"


def pixels(frame: bytes) -> bytes:
    w, h, pal, idx = decode_frame(frame)
    assert (w, h) == (160, 144) and len(idx) == w * h
    return b"".join(pal[3 * i: 3 * i + 3] for i in idx)


def settle(ws, quiet=0.3, timeout=5.0):
    """Last frame once the picture stops changing (frames are only sent on change)."""
    last, end = None, time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            m = recv(ws, quiet)
        except TimeoutError:
            assert last is not None
            return last
        if m.get("bytes"):
            last = m["bytes"]
    raise AssertionError("picture never settled")


@pytest.fixture
def game(client_factory, tmp_path):
    roms = tmp_path / "data" / "roms"
    roms.mkdir(parents=True)
    (roms / "test.gb").write_bytes(build())
    c = client_factory(cloudphone_enabled=True)
    c.app.state.gameboy.game = None
    return c


# ---- edge: CloudMosa's servers -------------------------------------------------
def test_cloudphone_only_for_game_and_login(game):
    r = game.get("/cp/", headers=cp())
    assert r.status_code == 303 and r.headers["location"] == "/login?next=/cp/"
    assert game.get("/login?next=/cp/", headers=cp()).status_code == 200
    assert game.get("/", headers=cp()).status_code == 403  # rest of the portal: Opera only
    assert game.get("/news", headers=cp()).status_code == 403


def test_cloudphone_forwarded_client_must_be_my_carrier(game):
    assert game.get("/login", headers=cp(phone="8.8.8.8")).status_code == 403
    assert game.get("/login", headers=cp(phone="")).status_code == 200  # no phone IP forwarded


def test_cloudphone_off_by_default_and_unlisted_range(client_factory):
    off = client_factory()
    assert off.get("/login", headers=cp()).status_code == 403
    on = client_factory(cloudphone_enabled=True)
    assert on.get("/login", headers=cp(peer="198.51.100.9")).status_code == 403
    assert on.get("/login", headers={**cp(peer="1.2.3.4")}).status_code == 403
    why = [e for e in list(on.app.state.seclog.recent) if "unlisted" in str(e)]
    assert why, "refusal should say the Cloud Phone range is not listed"


def test_page_login_and_csp(game):
    login(game, **cp())
    r = game.get("/cp/", headers=cp())
    assert r.status_code == 200 and 'data-rom="test.gb"' in r.text and "/cp/app.js" in r.text
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "wss://testserver" in csp and "unsafe-eval" not in csp
    js = game.get("/cp/app.js", headers=cp())
    assert js.status_code == 200 and js.headers["content-type"].startswith("text/javascript")
    assert "default-src 'none'" in game.get("/login", headers=cp()).headers["content-security-policy"]


# ---- the live WebSocket -----------------------------------------------------------
def test_ws_refused_without_session_or_from_other_site(game):
    with pytest.raises(WebSocketDisconnect):
        with game.websocket_connect(WS, headers={**cp(), **ORIGIN}):
            pass
    login(game, **cp())
    with pytest.raises(WebSocketDisconnect):
        with game.websocket_connect(live(game), headers={**cp(), "origin": "https://evil.example"}):
            pass
    bad_rom = live(game).replace("rom=test.gb", "rom=../x.gb")
    with pytest.raises(WebSocketDisconnect):
        with game.websocket_connect(bad_rom, headers={**cp(), **ORIGIN}) as ws:
            recv(ws)


def test_ws_streams_frames_and_keys(game):
    login(game, **cp())
    with game.websocket_connect(live(game), headers={**cp(), **ORIGIN}) as ws:
        assert next_text(ws) == "G"
        first = pixels(settle(ws))
        ws.send_text("dright")
        time.sleep(0.3)  # held for ~18 frames: the line scrolls
        ws.send_text("uright")
        moved = pixels(settle(ws))
        assert moved != first
        ws.send_text("da")
        ws.send_text("ua")  # a quick tap still reaches the game (min hold)
        inverted = pixels(settle(ws))
        assert inverted != moved
        ws.send_text("T")
        assert next_text(ws, "T1") == "T1"
        ws.send_text("nonsense")  # ignored, connection stays up
        ws.send_text("T")
        assert next_text(ws, "T0") == "T0"
    g = game.app.state.gameboy.game
    assert g is not None and g.dirty  # saved by the 5 s pause rule, not inside a frame


def test_ws_raw_frames(game):
    login(game, **cp())
    with game.websocket_connect(live(game, "&raw=1"), headers={**cp(), **ORIGIN}) as ws:
        f = next_frame(ws)
        assert f[:1] == b"R" and len(pixels(f)) == 160 * 144 * 3


def test_ws_pauses_when_idle_and_resumes(game):
    game.app.state.gblive.idle_pause_s = 0.4
    login(game, **cp())
    with game.websocket_connect(live(game), headers={**cp(), **ORIGIN}) as ws:
        assert next_text(ws, "P", timeout=5) == "P"
        ws.send_text("dleft")  # wakes it; that key is not played
        assert next_text(ws, "G") == "G"


def test_ws_take_over_panic_and_logout(game, monkeypatch):
    monkeypatch.setattr(gblive, "SESSION_CHECK_S", 0.2)
    login(game, **cp())
    with game.websocket_connect(live(game), headers={**cp(), **ORIGIN}) as first:
        next_frame(first)
        with game.websocket_connect(live(game), headers={**cp(), **ORIGIN}) as second:
            assert next_text(first, "X") == "X"  # the older screen is told and dropped
            next_frame(second)
            game.portal.call(game.app.state.panic, "test")
            assert next_text(second, "X") == "X"
    login(game, **cp())
    with game.websocket_connect(live(game), headers={**cp(), **ORIGIN}) as ws:
        next_frame(ws)
        game.app.state.sessions.revoke_all()  # End / expiry: the stream stops too
        with pytest.raises(WebSocketDisconnect):
            for _ in range(200):
                m = recv(ws, 3)
                if m["type"] == "websocket.close":
                    raise WebSocketDisconnect(m.get("code", 1000))


def test_encode_roundtrip():
    import numpy as np

    rng = np.random.default_rng(1)
    shades = np.array([[255, 255, 255, 255], [170, 170, 170, 255], [85, 85, 85, 255], [0, 0, 0, 255]], np.uint8)
    img = shades[rng.integers(0, 4, (144, 160))]
    for compress in (True, False):
        data = encode_frame(img, compress)
        assert pixels(data) == img[:, :, :3].tobytes()
    assert len(encode_frame(np.zeros((144, 160, 4), np.uint8))) < 200  # blank screen: tiny


# ---- regression: Cloud Phone opens the WebSocket from its own server, ----------
# ---- WITHOUT forwarding the phone's IP (seen live 2026-12-15). -----------------
def ws_headers_from_cloudmosa():
    return {"x-forwarded-for": CP_IP, "x-orig-forwarded-for": "", "user-agent": CP_UA, **ORIGIN}


def ticket(c):
    r = c.get("/cp/ticket", headers=cp())
    assert r.status_code == 200, r.text
    return r.json()["t"]


def test_ws_without_phone_ip_uses_ticket_and_keeps_login(game):
    login(game, **cp())
    t = ticket(game)
    with game.websocket_connect(f"{WS}&t={t}", headers=ws_headers_from_cloudmosa()) as ws:
        next_frame(ws)
    assert game.get("/cp/", headers=cp()).status_code == 200  # login survived
    assert len(game.app.state.sessions) == 1


def test_ticket_single_use_and_required(game):
    login(game, **cp())
    t = ticket(game)
    with game.websocket_connect(f"{WS}&t={t}", headers=ws_headers_from_cloudmosa()) as ws:
        next_frame(ws)
    for bad in (f"{WS}&t={t}", WS, f"{WS}&t=forged"):
        with pytest.raises(WebSocketDisconnect):
            with game.websocket_connect(bad, headers=ws_headers_from_cloudmosa()) as ws:
                recv(ws)
    assert game.get("/cp/", headers=cp()).status_code == 200  # refusals never kill the login


def test_ticket_needs_login_and_dies_with_session(game):
    assert game.get("/cp/ticket", headers=cp()).status_code == 404
    login(game, **cp())
    t = ticket(game)
    game.app.state.sessions.revoke_all()
    with pytest.raises(WebSocketDisconnect):
        with game.websocket_connect(f"{WS}&t={t}", headers=ws_headers_from_cloudmosa()) as ws:
            recv(ws)


def test_cloudphone_login_survives_requests_without_phone_ip(game):
    login(game, **cp())
    assert game.get("/cp/", headers=cp(phone="")).status_code == 200  # CloudMosa left the IP out
    assert game.get("/cp/", headers=cp(phone="113.210.99.1")).status_code == 200  # phone IP moved
    assert len(game.app.state.sessions) == 1


def test_cloudphone_cookie_still_bound(game):
    from conftest import opera
    login(game, **cp())
    other_ua = {**cp(), "user-agent": "Mozilla/5.0 (Cloud Phone; other)"}
    assert game.get("/cp/", headers=other_ua).status_code == 303  # not accepted...
    assert len(game.app.state.sessions) == 0  # ...and the stolen-looking cookie is killed
    login(game, **cp())
    assert game.get("/cp/", headers=opera()).status_code == 303  # same cookie via Opera: refused
    assert len(game.app.state.sessions) == 0
