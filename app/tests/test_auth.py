from conftest import PHONE_IP, UA, csrf_of, fresh_code, login, opera

from portal.security.totp import hotp


def test_rfc6238_vector():
    # RFC 6238 appendix B, SHA-1, T=59 -> 94287082 (8 digits) -> last 6 = 287082
    assert hotp(b"12345678901234567890", 59 // 30) == "287082"


def test_unauthenticated(client):
    r = client.get("/")
    assert r.status_code == 303 and r.headers["location"] == "/login"
    for path in ("/news", "/spotify", "/upload", "/chat", "/nope", "/u/anything"):
        assert client.get(path).status_code == 404, path
    page = client.get("/login")
    assert page.status_code == 200 and 'name="code"' in page.text
    assert "PANIC" not in page.text  # no footer before login
    assert len(page.content) < 5 * 1024


def test_login_cookie_flags(client):
    r = client.post("/login", data={"code": fresh_code(client), "next": "/news"})
    assert r.status_code == 303 and r.headers["location"] == "/news"
    sc = r.headers["set-cookie"]
    assert sc.startswith("__Host-sid=")
    low = sc.lower()
    for attr in ("httponly", "secure", "samesite=strict", "path=/", "max-age=2592000"):
        assert attr in low
    assert "domain=" not in low
    assert client.get("/news").status_code == 200


def test_code_is_single_use(client):
    code = fresh_code(client)
    assert client.post("/login", data={"code": code}).status_code == 303
    client.cookies.clear()
    r = client.post("/login", data={"code": code})
    assert r.status_code == 401 and "already-used" in r.text


def test_three_strikes_ban_then_expiry(client):
    for left in (2, 1, 0):
        r = client.post("/login", data={"code": "000000"})
        assert r.status_code == 401
    r = client.post("/login", data={"code": fresh_code(client)})  # right code, still banned
    assert r.status_code == 429 and "set-cookie" not in r.headers
    # another phone is not affected
    assert client.post("/login", data={"code": fresh_code(client)}, headers=opera(phone="113.210.9.9")).status_code == 303
    client.clock.advance(901)
    assert client.post("/login", data={"code": fresh_code(client)}).status_code == 303


def test_global_ceiling(client_factory):
    c = client_factory(login_global_fail_limit=4, login_fail_limit=10)
    for i in range(4):
        c.post("/login", data={"code": "111111"}, headers=opera(phone=f"113.210.1.{i + 1}"))
    r = c.post("/login", data={"code": fresh_code(c)}, headers=opera(phone="113.210.200.1"))
    assert r.status_code == 429


def test_session_absolute_expiry(authed):
    assert authed.get("/").status_code == 200
    authed.clock.advance(30 * 86400 + 1)
    assert authed.get("/").status_code == 303
    assert authed.get("/news").status_code == 404


def test_cookie_bound_to_subnet_and_ua(client_factory):
    c = login(client_factory())
    # same /16 (CGNAT drift) is fine
    assert c.get("/", headers=opera(phone="113.210.77.1")).status_code == 200
    # cookie replayed from another carrier subnet: refused AND the session is killed
    assert c.get("/news", headers=opera(phone="203.168.161.1")).status_code == 404
    assert c.get("/news").status_code == 404
    c2 = login(client_factory())
    assert c2.get("/news", headers=opera(ua=UA + " other")).status_code == 404
    assert c2.get("/news").status_code == 404


def test_new_session_id_each_login(authed):
    first = dict(authed.app.state.sessions._sessions)
    login(authed)
    assert not set(first) & set(authed.app.state.sessions._sessions)


def test_tier2_step_up(authed):
    assert authed.get("/upload").status_code == 200  # login counts as fresh
    authed.clock.advance(901)
    assert authed.get("/news").status_code == 200  # tier 1 unaffected
    r = authed.get("/chat")
    assert r.status_code == 303 and r.headers["location"] == "/login/step-up?next=/chat"
    assert authed.post("/threads", data={"text": "x"}).status_code == 303
    page = authed.get("/login/step-up?next=/chat")
    assert "fresh 6-digit code" in page.text
    bad = authed.post("/login/step-up", data={"csrf": "nope", "code": fresh_code(authed), "next": "/chat"})
    assert bad.status_code == 403
    r = authed.post("/login/step-up", data={"csrf": csrf_of(authed), "code": fresh_code(authed), "next": "/chat"})
    assert r.status_code == 303 and r.headers["location"] == "/chat"
    assert authed.get("/chat").status_code == 200


def test_no_cache_headers_everywhere(authed):
    for path in ("/", "/chat", "/upload", "/login", "/nope"):
        h = authed.get(path).headers
        assert h["cache-control"] == "no-store, no-cache, must-revalidate, private", path
        assert h["pragma"] == "no-cache"
        assert h["referrer-policy"] == "no-referrer"
        assert "default-src 'none'" in h["content-security-policy"]


def test_panic_kills_everything(client_factory):
    a = login(client_factory())
    st = a.app.state
    csrf = csrf_of(a)
    # a second device logged in on the same server
    token2, _ = st.sessions.create(st.sessions.binding(PHONE_IP, UA))
    link = st.media_tokens.issue("/spotify/stream.mp3")
    page = a.get("/")
    assert 'accesskey="0"' in page.text and "PANIC" in page.text
    r = a.post("/panic", data={"csrf": csrf})
    assert r.status_code == 200 and "__Host-sid=" in r.headers["set-cookie"]
    assert len(st.sessions) == 0
    assert not st.media_tokens.check("/spotify/stream.mp3", link.split("t=")[1], PHONE_IP)
    assert a.get("/news").status_code == 404


def test_panic_requires_csrf(authed):
    assert authed.post("/panic", data={"csrf": "x"}).status_code == 403
    assert authed.post("/panic", data={"csrf": "é"}).status_code == 403  # non-ASCII: no 500
    assert len(authed.app.state.sessions) == 1


def test_cli_kill_switch(authed):
    s = authed.app.state.settings
    (s.data_dir / "panic").write_text("now")
    assert authed.get("/news").status_code == 404
    assert len(authed.app.state.sessions) == 0


def test_next_param_no_open_redirect(client):
    for bad in ("//evil.example", "https://evil.example", "/a/../b", "javascript:x"):
        r = client.post("/login", data={"code": fresh_code(client), "next": bad})
        assert r.headers["location"] == "/", bad
        client.cookies.clear()


def test_rate_limit(client_factory):
    c = login(client_factory(rate_limit_per_min=3))
    codes = [c.get("/").status_code for _ in range(4)]
    assert codes[-1] == 429
