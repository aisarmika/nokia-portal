"""Spike checks for the Cloud Phone music test: stays behind the login, gets a
CSP that allows same-origin audio, and the live stream produces MP3."""

import shutil

import pytest
from conftest import login
from test_cloudphone import cp, game  # noqa: F401  (fixture)


def test_music_test_needs_login_and_allows_audio(game):  # noqa: F811
    for path in ("/cp/music-test", "/cp/music-test/ev?e=x", "/cp/music-test/live.mp3"):
        assert game.get(path, headers=cp()).status_code == 404, path  # hidden until logged in
    login(game, **cp())
    r = game.get("/cp/music-test", headers=cp())
    assert r.status_code == 200 and "media-src 'self'" in r.headers["content-security-policy"]
    assert game.get("/cp/music-test/ev?e=play%3Cscript%3E&t=1&v=hidden", headers=cp()).status_code == 204
    assert game.get("/cp/music-test/file.mp3", headers=cp()).status_code == 404  # not made yet
    assert "/cp/music-test" in game.get("/cp/", headers=cp()).text


@pytest.mark.skipif(not shutil.which("ffmpeg"), reason="ffmpeg not installed here (it is on the Pi)")
def test_live_stream_is_mp3(game):  # noqa: F811
    login(game, **cp())
    with game.stream("GET", "/cp/music-test/live.mp3", headers=cp()) as r:
        assert r.headers["content-type"] == "audio/mpeg"
        head = next(r.iter_bytes())
        assert head[:3] == b"ID3" or head[0] == 0xFF
