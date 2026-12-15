import ipaddress

from conftest import OPERA_IP, PHONE_IP, direct, fresh_code, opera
from fastapi.testclient import TestClient


def get(c, path="/login", headers=None, client=None):
    if client:
        tc = TestClient(c.app, base_url="https://testserver", client=client, follow_redirects=False)
        return tc.get(path, headers=headers)
    return c.get(path, headers=headers)


def test_opera_plus_carrier_allowed(client):
    assert get(client).status_code == 200


def test_direct_carrier_html_refused(client):
    assert get(client, headers=direct()).status_code == 403


def test_opera_with_foreign_client_refused(client):
    assert get(client, headers=opera(phone="8.8.8.8")).status_code == 403
    h = opera()
    h["x-orig-forwarded-for"] = ""  # Opera without a client IP
    assert get(client, headers=h).status_code == 403


def test_random_internet_refused(client):
    assert get(client, headers={"x-forwarded-for": "8.8.8.8"}).status_code == 403


def test_spoofed_orig_xff_from_non_opera_ignored(client):
    # attacker (not an Opera IP) claims to forward for a Malaysian phone
    h = {"x-forwarded-for": "8.8.8.8", "x-orig-forwarded-for": PHONE_IP}
    assert get(client, headers=h).status_code == 403


def test_xff_only_trusted_from_caddy(client):
    # connecting directly (not via Caddy's subnet) with forged headers
    r = get(client, headers=opera(), client=("198.51.100.7", 1234))
    assert r.status_code == 403


def test_media_direct_only(client_factory):
    c = client_factory()
    assert c.get("/spotify/stream.mp3", headers=opera()).status_code == 403
    assert c.get("/spotify/stream.mp3", headers=direct()).status_code == 404  # allowed edge, no token
    assert c.get("/spotify/stream.mp3", headers=direct("8.8.8.8")).status_code == 403
    c2 = client_factory(media_allow_via_opera=True)
    assert c2.get("/spotify/stream.mp3", headers=opera()).status_code == 404  # edge ok now


def test_fail_closed_without_asn_data(client_factory):
    c = client_factory(opera_cidrs="", carrier_cidrs="")
    assert c.get("/login").status_code == 403


def test_filter_off(client_factory):
    c = client_factory(edge_filter=False)
    assert c.get("/login", headers={"x-forwarded-for": "8.8.8.8"}).status_code == 200


def test_lan_toggle(client_factory):
    lan = {"x-forwarded-for": "192.168.1.20"}
    assert client_factory().get("/login", headers=lan).status_code == 403
    assert client_factory(allow_private_ips=True).get("/login", headers=lan).status_code == 200


def test_require_opera_header(client_factory):
    c = client_factory(opera_require_header=True)
    assert c.get("/login").status_code == 200  # UA says Opera Mini
    h = opera(ua="Mozilla/5.0")
    assert c.get("/login", headers=h).status_code == 403
    h["via"] = "1.1 Opera Mini proxy"
    assert c.get("/login", headers=h).status_code == 200


def test_asn_lookup_path(client_factory):
    c = client_factory(opera_cidrs="", carrier_cidrs="")
    edge = c.app.state.edge

    class FakeReader:
        def get(self, ip):
            return {"autonomous_system_number": {OPERA_IP: 39832, PHONE_IP: 9534}.get(ip, 15169)}

    edge._reader = FakeReader()
    edge.ready = True
    assert c.get("/login").status_code == 200
    assert edge.asn(ipaddress.ip_address("8.8.8.8")) == 15169
    assert c.get("/login", headers=opera(phone="8.8.4.4")).status_code == 403


def test_lockout_keyed_on_phone_not_opera_node(client):
    # Opera load-balances: the same phone arrives via different proxy nodes
    for node in ("195.189.142.11", "195.189.142.12", "195.189.143.1"):
        client.post("/login", data={"code": "000000"}, headers=opera(proxy=node))
    r = client.post("/login", data={"code": fresh_code(client)}, headers=opera(proxy="195.189.142.99"))
    assert r.status_code == 429


def test_healthz_loopback_only(client):
    assert get(client, "/healthz").status_code == 404
    assert get(client, "/healthz", client=("127.0.0.1", 5)).text == "ok"
