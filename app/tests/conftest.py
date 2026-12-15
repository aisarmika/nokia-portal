import stat

import pytest
from fastapi.testclient import TestClient

from portal.config import Settings
from portal.main import create_app

TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
OPERA_NET, OPERA_IP = "195.189.142.0/23", "195.189.142.10"
CARRIER_NETS = "113.210.0.0/16, 203.168.160.0/19"
PHONE_IP = "113.210.5.5"
CADDY = ("172.30.0.10", 40000)  # trusted reverse proxy peer
UA = "Opera/9.80 (Series 30+; Opera Mini/8.0/191; U; en) Presto/2.12"


def opera(phone=PHONE_IP, proxy=OPERA_IP, ua=UA):
    """Headers as Caddy forwards an Opera Mini request."""
    return {"x-forwarded-for": proxy, "x-orig-forwarded-for": f"10.20.30.40, {phone}", "user-agent": ua}


def direct(ip=PHONE_IP):
    """Headers as Caddy forwards the phone's native media player."""
    return {"x-forwarded-for": ip, "x-orig-forwarded-for": "", "user-agent": "MocorPlayer/1.0"}


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


@pytest.fixture
def settings_factory(tmp_path):
    def make(**kw):
        base = dict(
            totp_secret=TOTP_SECRET,
            data_dir=tmp_path / "data",
            feeds_file=tmp_path / "none.toml",
            upload_min_free_mb=0,
            asn_db_path=None,
            kev_auto_refresh=False,
            opera_cidrs=OPERA_NET,
            carrier_cidrs=CARRIER_NETS,
        )
        base.update(kw)
        return Settings(**base)

    return make


@pytest.fixture
def client_factory(settings_factory):
    clients = []

    def make(**kw):
        app = create_app(settings_factory(**kw))
        c = TestClient(app, base_url="https://testserver", follow_redirects=False, client=CADDY, headers=opera())
        c.__enter__()
        clock = Clock()
        clock.advance(10_000 * len(clients))  # apps may share data_dir (and its TOTP replay state)
        st = app.state
        for obj in (st.totp, st.sessions, st.login_guard, st.media_tokens):
            obj.clock = clock
        c.clock = clock
        clients.append(c)
        return c

    yield make
    for c in clients:
        c.__exit__(None, None, None)


def fresh_code(c) -> str:
    c.clock.advance(30)  # codes are single-use: move to the next time step
    return c.app.state.totp.now()


def login(c, **headers):
    r = c.post("/login", data={"code": fresh_code(c), "next": "/"}, headers=headers or None)
    assert r.status_code == 303, r.text
    return c


def csrf_of(c) -> str:
    sessions = c.app.state.sessions._sessions
    assert len(sessions) >= 1
    return list(sessions.values())[-1].csrf


@pytest.fixture
def client(client_factory):
    return client_factory()


@pytest.fixture
def authed(client):
    return login(client)


@pytest.fixture
def fake_bins(tmp_path):
    """Fake ffmpeg so pipelines run without real codecs."""
    d = tmp_path / "bin"
    d.mkdir()
    ffmpeg = d / "ffmpeg"
    # last arg = output ("pipe:1" -> stdout); "-i <file>" = file input (remux mode);
    # "-f lavfi -i sine=..." = generated test tone (200 kB of bytes)
    ffmpeg.write_text(
        '#!/bin/sh\nin=pipe:0; prev=""\nfor a; do [ "$prev" = "-i" ] && in=$a; prev=$a; out=$a; done\n'
        'case "$in" in sine=*) head -c 200000 /dev/zero | tr "\\0" "A"; exit 0;; esac\n'
        'if [ "$in" = "pipe:0" ]; then src=/dev/stdin; else src=$in; fi\n'
        'if [ "$out" = "pipe:1" ]; then cat "$src"; else cat "$src" > "$out"; fi\n'
    )
    ffmpeg.chmod(ffmpeg.stat().st_mode | stat.S_IEXEC)
    return {"ffmpeg_bin": str(ffmpeg)}
