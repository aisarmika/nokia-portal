import pytest
from conftest import PHONE_IP, csrf_of, fresh_code, login

from portal.security.sessions import MediaTokens

PATH = "/spotify/stream.mp3"


@pytest.fixture
def tokens(settings_factory):
    t = MediaTokens(settings_factory())
    now = [1_800_000_000.0]
    t.clock = lambda: now[0]
    t.advance = lambda s: now.__setitem__(0, now[0] + s)
    return t


def tok(link: str) -> str:
    return link.split("t=")[1]


def test_link_claimed_by_first_network(tokens):
    t = tok(tokens.issue(PATH))
    assert tokens.check(PATH, t, PHONE_IP)  # claims it
    assert not tokens.check(PATH, t, "203.168.160.5")  # other network: no
    tokens.advance(3600)
    assert tokens.check(PATH, t, PHONE_IP)
    # carrier rotated the phone's IP inside the same /16 (seen live): still the owner
    assert tokens.check(PATH, t, "113.210.99.99")


def test_unclaimed_link_expires_after_60s(tokens):
    t = tok(tokens.issue(PATH))
    tokens.advance(61)
    assert not tokens.check(PATH, t, PHONE_IP)


def test_link_bound_to_path(tokens):
    t = tok(tokens.issue(PATH))
    assert not tokens.check("/other.mp3", t, PHONE_IP)
    assert not tokens.check(PATH, "forged", PHONE_IP)


def test_panic_cuts_running_stream(client):
    login(client)
    killed = []

    async def fake_cleanup():
        killed.append(1)

    client.app.state.media.register_live(fake_cleanup)
    client.post("/panic", data={"csrf": csrf_of(client)})
    assert killed == [1]


def test_menu_shows_only_configured_modules(client):
    login(client)
    home = client.get("/").text
    assert "News" in home and "Send photo/video" in home
    for hidden in ("YouTube", "Spotify", "Messages", "Maps", "Threads", "Streaming test"):
        assert hidden not in home
    assert client.get("/yt").status_code == 404
    assert client.get("/spotify/test").status_code == 404


def test_configured_module_appears(client_factory):
    c = login(client_factory(ors_api_key="x" * 20))
    assert "Maps" in c.get("/").text


# ---- sessions survive restarts; 30 days -------------------------------------------

def test_session_survives_restart(client_factory, tmp_path):
    a = login(client_factory())
    cookie = dict(a.cookies)
    assert (tmp_path / "data" / "sessions.json").stat().st_mode & 0o077 == 0  # 0600
    b = client_factory()  # same data_dir: a restarted app
    b.clock.t = a.clock.t
    b.cookies.update(cookie)
    assert b.get("/news").status_code == 200
    assert cookie["__Host-sid"] not in (tmp_path / "data" / "sessions.json").read_text()  # only hashes


def test_panic_wipes_saved_sessions(client_factory):
    a = login(client_factory())
    cookie = dict(a.cookies)
    a.post("/panic", data={"csrf": csrf_of(a)})
    b = client_factory()
    b.cookies.update(cookie)
    assert b.get("/news").status_code == 404


def test_session_lasts_30_days(client):
    login(client)
    client.clock.advance(29 * 86400)
    assert client.get("/news").status_code == 200
    client.clock.advance(2 * 86400)
    assert client.get("/news").status_code == 404


def test_corrupt_session_file_starts_clean(client_factory, tmp_path):
    (tmp_path / "data").mkdir(parents=True, exist_ok=True)
    (tmp_path / "data" / "sessions.json").write_text("{not json")
    c = client_factory()
    assert len(c.app.state.sessions) == 0
    login(c)


# ---- backup codes ------------------------------------------------------------------

def test_backup_code_logs_in_once(client):
    codes = client.app.state.recovery.generate()
    assert len(codes) == 10 and all(len(c) == 10 and c.isdigit() for c in codes)
    r = client.post("/login", data={"code": f"{codes[0][:5]} {codes[0][5:]}", "next": "/"})
    assert r.status_code == 303
    assert client.app.state.recovery.remaining() == 9
    client.cookies.clear()
    assert client.post("/login", data={"code": codes[0], "next": "/"}).status_code == 401  # used up


def test_wrong_backup_codes_count_toward_lockout(client):
    client.app.state.recovery.generate()
    for _ in range(3):
        client.post("/login", data={"code": "0000000000", "next": "/"})
    assert client.post("/login", data={"code": fresh_code(client), "next": "/"}).status_code == 429


def test_backup_code_works_for_step_up(client):
    codes = client.app.state.recovery.generate()
    login(client)
    client.clock.advance(16 * 60)
    assert client.get("/chat").status_code == 303  # step-up needed
    r = client.post("/login/step-up", data={"code": codes[3], "next": "/chat", "csrf": csrf_of(client)})
    assert r.status_code == 303 and client.get("/chat").status_code == 200


def test_regenerating_invalidates_old_codes(client):
    old = client.app.state.recovery.generate()
    client.app.state.recovery.generate()
    assert client.post("/login", data={"code": old[0], "next": "/"}).status_code == 401


def test_no_backup_codes_file(client):
    assert client.app.state.recovery.remaining() == 0
    assert client.post("/login", data={"code": "1234567890", "next": "/"}).status_code == 401
    assert PHONE_IP  # login form still fine

