"""Security dashboard (log, sessions, scanners, homelab health, KEV watch) and
Files to phone."""

import json
import os
import re
import time

import pytest
from conftest import PHONE_IP, csrf_of, direct, fresh_code, login, opera

from portal.services.health import decode_throttled
from portal.services.http import FetchError
from portal.services.seclog import MAX_IPS, SecLog, clean_path
from portal.services.vulns import load_stack

BUDGET = 5 * 1024
SCANNER = "45.33.32.156"


# ---- scanner watch + event log ------------------------------------------------------
def test_refused_requests_are_tracked(authed):
    for path in ("/.env", "/wp-login.php", "/.env"):
        assert authed.get(path, headers=direct(SCANNER)).status_code == 403
    log = authed.app.state.seclog
    assert log.ips[SCANNER]["n"] == 3 and log.ips[SCANNER]["paths"] == {"/.env": 2, "/wp-login.php": 1}
    assert log.today() == 3
    page = authed.get("/security/scans").text
    assert SCANNER in page and "x3" in page and "html not via opera" in page
    assert "/.env" in authed.get("/security/scans?v=paths").text
    assert "/wp-login.php" in authed.get("/security/scans?v=recent").text


def test_scanner_data_is_capped_and_sanitised(settings_factory, tmp_path):
    class NoEdge:
        def asn_info(self, ip):
            return None, ""

    log = SecLog(None, NoEdge(), "Asia/Kuala_Lumpur")
    for i in range(MAX_IPS + 50):
        log.refused(f"10.0.{i // 250}.{i % 250}", f"/p{i}", "x")
    assert len(log.ips) == MAX_IPS and len(log.paths) <= 200
    assert clean_path("/a b\x00<script>" + "x" * 100).startswith("/a?b?<script>")
    assert len(clean_path("/" + "x" * 500)) == 60


def test_events_logged_and_shown(client):
    st = client.app.state
    bad = {"code": "000000", "next": "/"}
    client.post("/login", data=bad)
    login(client)
    kinds = [e[1] for e in st.seclog.events]
    assert kinds == ["login_fail", "login"]
    page = client.get("/security/log").text
    assert "Wrong code" in page and "Login" in page and PHONE_IP in page
    assert "1 alerts" in client.get("/security").text
    assert "1 alerts" in client.get("/").text  # home menu shows it too


def test_lockout_and_backup_code_events(client):
    st = client.app.state
    codes = st.recovery.generate()
    for _ in range(3):
        client.post("/login", data={"code": "000000", "next": "/"})
    assert [e[1] for e in st.seclog.events][-1] == "lockout"
    other = {"x-forwarded-for": "195.189.142.10", "x-orig-forwarded-for": "113.210.9.9"}
    client.post("/login", data={"code": codes[0], "next": "/"}, headers=other)
    assert st.seclog.events[-1][1] == "login"
    assert st.seclog.events[-2][1] == "backup" and "9 left" in st.seclog.events[-2][4]


def test_panic_and_hijack_events(authed):
    st = authed.app.state
    # same cookie from another network: the session is killed and logged
    r = authed.get("/", headers=opera(phone="203.168.160.5"))
    assert r.status_code == 303
    assert st.seclog.events[-1][1] == "hijack"
    login(authed)
    authed.post("/panic", data={"csrf": csrf_of(authed)})
    assert st.seclog.events[-1][1] == "panic"


def test_seclog_persists(client_factory):
    c = login(client_factory())
    c.get("/.env", headers=direct(SCANNER))
    c.app.state.seclog.save()
    c2 = client_factory()  # same data_dir
    assert SCANNER in c2.app.state.seclog.ips
    assert [e[1] for e in c2.app.state.seclog.events] == ["login"]


# ---- sessions ---------------------------------------------------------------------------
def test_list_and_end_other_session(authed):
    st = authed.app.state
    _, other = st.sessions.create("x" * 64, ip="113.210.1.1", ua="Other phone")
    page = authed.get("/security/sessions").text
    assert "This phone" in page and "Other phone" in page
    r = authed.post("/security/sessions/end", data={"csrf": _my_csrf(authed), "sid": other.sid})
    assert r.status_code == 303 and r.headers["location"] == "/security/sessions?ok=1"
    assert len(st.sessions) == 1
    assert st.seclog.events[-1][1] == "kill"


def _my_csrf(c):
    return next(v.csrf for v in c.app.state.sessions._sessions.values() if v.ua.startswith("Opera"))


def test_end_own_session_logs_out(authed):
    me = next(iter(authed.app.state.sessions._sessions.values()))
    r = authed.post("/security/sessions/end", data={"csrf": me.csrf, "sid": me.sid})
    assert r.headers["location"] == "/login"
    assert authed.get("/security").status_code == 404


def test_end_session_needs_csrf(authed):
    st = authed.app.state
    _, other = st.sessions.create("x" * 64)
    authed.post("/security/sessions/end", data={"csrf": "nope", "sid": other.sid})
    assert len(st.sessions) == 2


def test_security_pages_need_login(client):
    for p in ("/security", "/security/log", "/security/scans", "/security/health", "/security/vulns", "/files"):
        assert client.get(p).status_code == 404


# ---- homelab health -------------------------------------------------------------------------
HEALTH = {
    "host": "pi-lab", "uptime_s": 900000, "load1": 0.4, "mem_total_mb": 905, "mem_avail_mb": 450,
    "disk_pct": 14, "disk_free_gb": 52.9, "temp_c": 54.8, "throttled": "0x50005",
    "updates": {"total": 3, "security": 1, "names": ["openssl"]}, "reboot_required": False,
    "unattended": False, "ssh_hardened": False, "firewall": False,
    "ssh": {"failed_24h": 4, "accepted_24h": 2, "top": [["1.2.3.4", 4]]},
    "containers": [{"name": "pihole", "state": "running", "status": "Up 10 days (healthy)"},
                   {"name": "dnscrypt", "state": "exited", "status": "Exited (1) 2 hours ago"},
                   {"name": "hello", "state": "exited", "status": "Exited (0) 3 months ago"}],
    "pihole": {"total": 41322, "blocked": 73, "pct": 0.18, "top_blocked": [["ads.example.com", 8]]},
    "kuma": [{"name": "pi-lab", "active": True, "status": 1}, {"name": "nas", "active": True, "status": 0}],
}


def write_health(c, **over):
    d = dict(HEALTH, ts=time.time(), **over)
    c.app.state.settings.health_file.write_text(json.dumps(d))


def test_throttled_decoding():
    now, past = decode_throttled("0x50005")
    assert now == ["under-voltage", "throttled"] and past == ["under-voltage", "throttled"]
    assert decode_throttled("0x50000") == ([], ["under-voltage", "throttled"])
    assert decode_throttled("junk") == ([], [])


def test_health_page(authed):
    assert "No data" in authed.get("/security/health").text
    write_health(authed)
    page = authed.get("/security/health").text + authed.get("/security/health?p=2").text
    for s in ("under-voltage, throttled NOW", "Security updates: 1 pending", "OFF: run harden-pi.sh",
              "1.2.3.4 x4", "dnscrypt", "ads.example.com", "nas: DOWN"):
        assert s in page, s
    level, text = authed.app.state.health.summary()
    assert level == "bad" and text.startswith("3 problems")  # power, dnscrypt crashed, nas down (not "hello")


def test_health_stale_and_all_ok(authed):
    ok = dict(throttled="0x0", updates={"total": 0, "security": 0}, unattended=True, ssh_hardened=True,
              firewall=True, ssh={"failed_24h": 0}, containers=[], kuma=[])
    write_health(authed, **ok)
    assert authed.app.state.health.summary() == ("ok", "all OK")
    d = json.loads(authed.app.state.settings.health_file.read_text())
    d["ts"] = time.time() - 3600
    authed.app.state.settings.health_file.write_text(json.dumps(d))
    assert "cron job" in authed.get("/security/health").text


# ---- exploited vulns (CISA KEV) ---------------------------------------------------------------
def kev(n_old=30):
    today = time.strftime("%Y-%m-%d")
    vulns = [
        {"cveID": "CVE-2026-1001", "vendorProject": "Vite", "product": "Vite", "vulnerabilityName": "Vite path traversal",
         "dateAdded": today, "shortDescription": "Arbitrary file read.", "requiredAction": "Upgrade.",
         "dueDate": today, "knownRansomwareCampaignUse": "Unknown", "cwes": ["CWE-22"]},
        {"cveID": "CVE-2026-1002", "vendorProject": "Acme", "product": "Invite Manager", "vulnerabilityName": "x",
         "dateAdded": today, "shortDescription": "", "requiredAction": "", "dueDate": today,
         "knownRansomwareCampaignUse": "Known", "cwes": []},
        {"cveID": "CVE-2026-1003", "vendorProject": "GitHub", "product": "Enterprise Server",
         "vulnerabilityName": "GHES RCE", "dateAdded": today, "shortDescription": "RCE.", "requiredAction": "Patch.",
         "dueDate": today, "knownRansomwareCampaignUse": "Known", "cwes": []},
        {"cveID": "not-a-cve", "vendorProject": "Bad", "product": "x", "dateAdded": today},
    ]
    vulns += [{"cveID": f"CVE-2020-{1000 + i}", "vendorProject": "Fortinet", "product": "FortiOS",
               "vulnerabilityName": "old", "dateAdded": "2020-01-01", "dueDate": "2020-02-01"} for i in range(n_old)]
    return json.dumps({"catalogVersion": "2026.12.11", "vulnerabilities": vulns}).encode()


@pytest.fixture
def kev_client(authed, monkeypatch):
    calls = []

    async def fake_get(url, max_bytes, max_redirects=5):
        calls.append(url)
        if "known_exploited" in url:
            return url, kev()
        if "epss" in url:
            return url, b'{"data":[{"cve":"CVE-2026-1003","epss":"0.91","percentile":"0.998"}]}'
        if "nvd" in url:
            return url, json.dumps({"vulnerabilities": [{"cve": {
                "published": "2026-12-01T00:00:00", "vulnStatus": "Analyzed",
                "descriptions": [{"lang": "en", "value": "NVD text here."}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}}]}).encode()
        raise FetchError("unexpected")

    monkeypatch.setattr(authed.app.state.http, "get_public", fake_get)
    authed.calls = calls
    return authed


def test_stack_matching_whole_words(kev_client):
    page = kev_client.get("/security/vulns/mine").text
    assert "Vite Vite" in page and "GitHub Enterprise Server" in page and "Fortinet FortiOS" in page
    assert "Invite" not in page  # "vite" must not match inside "Invite"
    assert "ransomware" in page and "NEW" in page
    vs = kev_client.app.state.vulns
    assert len(vs.items) == 33 and vs.match(vs.get("CVE-2026-1001")) == ("CI/CD & code", "vite")
    # visiting page 1 marks them seen: no NEW badge next time
    assert "NEW" not in kev_client.get("/security/vulns/mine").text
    assert vs.new_for_me() == 0


def test_kev_cached_and_served_when_source_down(kev_client, monkeypatch):
    kev_client.get("/security/vulns")
    n = len(kev_client.calls)
    kev_client.get("/security/vulns/new")
    assert len(kev_client.calls) == n  # cached, no refetch
    vs = kev_client.app.state.vulns
    assert vs.cache.exists()

    async def down(url, max_bytes, max_redirects=5):
        raise FetchError("HTTP 503")

    monkeypatch.setattr(kev_client.app.state.http, "get_public", down)
    vs.fetched = 0  # stale
    assert kev_client.get("/security/vulns").status_code == 200  # stale copy still served
    vs.items = []
    vs.cache.unlink()
    assert kev_client.get("/security/vulns").status_code == 502


def test_new_list_and_overview(kev_client):
    page = kev_client.get("/security/vulns").text
    assert "2026.12.11" in page and "33 bugs" in page
    new = kev_client.get("/security/vulns/new").text
    assert "CVE-2026-1002" in new and "CVE-2020-1000" not in new


@pytest.mark.parametrize("q", ["2026 1003", "20261003", "cve-2026-1003", "CVE 2026 1003"])
def test_lookup_keypad_input(kev_client, q):
    r = kev_client.get("/security/vulns/lookup", params={"q": q})
    assert r.status_code == 303 and r.headers["location"] == "/security/vulns/cve/CVE-2026-1003"


def test_lookup_rejects_junk(kev_client):
    assert kev_client.get("/security/vulns/lookup", params={"q": "hello"}).status_code == 400
    assert kev_client.get("/security/vulns/cve/CVE-XX").status_code == 404


def test_cve_detail_enriched(kev_client):
    page = kev_client.get("/security/vulns/cve/CVE-2026-1003").text
    for s in ("GitHub Enterprise Server", "Exploited in the wild", "used by ransomware", "In your stack",
              "EPSS <b>91.0%</b>", "9.8 CRITICAL"):
        assert s in page, s
    other = kev_client.get("/security/vulns/cve/CVE-2025-9999").text
    assert "Not on CISA" in other and "NVD text here." in other


def test_custom_stack_file(tmp_path):
    f = tmp_path / "stack.toml"
    f.write_text('[stack]\n"Mine" = ["Fortinet", " ", "kubernetes"]\n')
    assert load_stack(f) == {"Mine": ["fortinet", "kubernetes"]}
    f.write_text("not toml [[[")
    assert "CI/CD & code" in load_stack(f)


# ---- files to phone ------------------------------------------------------------------------------
@pytest.fixture
def files(authed):
    d = authed.app.state.settings.files_dir
    (d / "song one.mp3").write_bytes(b"ID3" + b"x" * 5000)
    (d / "page.html").write_text("<script>alert(1)</script>")
    (d / ".hidden.mp3").write_bytes(b"x")
    (d / ".song.mp3.part").write_bytes(b"x")
    (d / "half.mp3.part").write_bytes(b"x")
    os.symlink(authed.app.state.settings.data_dir / "sessions.json", d / "link.mp3")
    (d / "sub").mkdir()
    return authed


def link_of(page: str) -> str:
    return re.search(r'href="(/files/get/[^"]+)"', page).group(1).replace("&amp;", "&")


def test_files_listing_hides_junk(files):
    page = files.get("/files").text
    assert "song one.mp3" in page and "page.html" in page
    for hidden in (".hidden", ".part", "link.mp3", ">sub<"):
        assert hidden not in page


def test_file_download_single_claim(files):
    page = files.get("/files/f", params={"n": "song one.mp3"}).text
    href = link_of(page)
    assert href.startswith("/files/get/song%20one.mp3?t=")
    r = files.get(href, headers=direct())  # the phone itself
    assert r.status_code == 200 and r.content.startswith(b"ID3")
    assert r.headers["content-type"] == "audio/mpeg"
    assert r.headers["content-disposition"].startswith("attachment")
    assert files.get(href, headers=direct("203.168.160.5")).status_code == 404  # other network
    # a token for one file never opens another
    other = href.replace("song%20one.mp3", "page.html")
    assert files.get(other, headers=direct()).status_code == 404


def test_html_file_never_served_as_page(files):
    href = link_of(files.get("/files/f", params={"n": "page.html"}).text)
    r = files.get(href, headers=direct())
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["content-disposition"].startswith("attachment")


@pytest.mark.parametrize("name", ["link.mp3", "../sessions.json", ".hidden.mp3", "sub", "half.mp3.part", "nope"])
def test_bad_names_refused(files, name):
    assert files.get("/files/f", params={"n": name}).status_code == 404
    tok = files.app.state.media_tokens.token("/files/get/" + name)
    r = files.get("/files/get/" + name, params={"t": tok}, headers=direct())
    assert r.status_code in (403, 404)  # "../" is normalised away -> not a media path -> refused


def test_delete_file(files):
    r = files.post("/files/delete", data={"csrf": csrf_of(files), "n": "song one.mp3"})
    assert r.status_code == 303
    assert not (files.app.state.settings.files_dir / "song one.mp3").exists()
    assert files.post("/files/delete", data={"csrf": csrf_of(files), "n": "link.mp3"}).status_code == 404
    assert (files.app.state.settings.files_dir / "link.mp3").is_symlink()


# ---- menu + security news ---------------------------------------------------------------------------
def test_menu_order(authed):
    page = authed.get("/").text
    keys = re.findall(r'accesskey="(\d)"><b>\d</b> ([^<]+)<', page)
    assert keys[:4] == [("1", "News"), ("2", "Files to phone"), ("3", "Send photo/video to Pi"), ("4", "Security")]


def test_security_news_group(authed):
    news = authed.app.state.news
    assert [f.id for f in news.feeds] == ["mm", "fmt", "soya", "thn", "bc"]
    assert "mycert" in [f.id for f in news.security_feeds]
    assert "MyCERT" in authed.get("/security/news").text
    assert "MyCERT" not in authed.get("/news").text


# ---- 5 KB budget with worst-case data ------------------------------------------------------------------
@pytest.fixture
def heavy(kev_client):
    st = kev_client.app.state
    for i in range(MAX_IPS):
        for j in range(6):
            st.seclog.refused(f"45.{i // 200}.{i % 200}.1", "/" + "a" * 70 + str(j), "opera client not MY carrier")
    for i in range(40):
        st.seclog.event("login_fail", "113.210.5.5", "x" * 80)
    for i in range(10):
        st.sessions.create("y" * 64, ip="113.210.1.1", ua="U" * 200)
    write_health(kev_client, containers=[{"name": "c" * 40, "state": "running", "status": "s" * 60}] * 20,
                 kuma=[{"name": "k" * 40, "active": True, "status": 0}] * 20)
    for i in range(12):
        (st.settings.files_dir / (f"{i:02d}" + "n" * 190 + ".mp3")).write_bytes(b"x")
    return kev_client


HEAVY = ["/", "/security", "/security/log", "/security/sessions", "/security/scans", "/security/scans?v=paths",
         "/security/scans?v=recent", "/security/health", "/security/news", "/security/vulns",
         "/security/vulns/mine", "/security/vulns/new", "/security/vulns/stack", "/security/vulns/cve/CVE-2026-1003",
         "/files"]


@pytest.mark.parametrize("path", HEAVY)
def test_budget_and_keys(heavy, path):
    r = heavy.get(path)
    assert r.status_code == 200, (path, r.text[:300])
    assert len(r.content) < BUDGET, f"{path} is {len(r.content)} bytes"
    keys = re.findall(r'accesskey="([^"]+)"', r.text)
    assert len(keys) == len(set(keys)), f"duplicate accesskeys on {path}: {keys}"
    assert "0" in keys and "9" in keys
    assert "<script" not in r.text


def test_file_page_budget(heavy):
    name = sorted(p.name for p in heavy.app.state.settings.files_dir.iterdir())[0]
    r = heavy.get("/files/f", params={"n": name})
    assert r.status_code == 200 and len(r.content) < BUDGET
