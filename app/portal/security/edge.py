"""Who is really talking to us? Opera Mini proxy vs direct carrier connection.

Header flow (Caddy/Nginx must be configured as in deploy/):
  X-Forwarded-For       set by OUR reverse proxy = the IP that connected to it
                        (an Opera proxy node, or the phone itself for media)
  X-Orig-Forwarded-For  copy of the X-Forwarded-For the connecting peer sent.
                        Trusted ONLY when that peer is a verified Opera proxy;
                        Opera documents the first non-internal entry as the
                        phone's carrier IP.

Trust anchor = the peer's ASN/CIDR. Via / X-OperaMini-* headers are spoofable
and only used as an optional extra condition (PORTAL_OPERA_REQUIRE_HEADER).

Cloud Phone (CloudMosa's cloud browser, for the live Game Boy widget) is a
second proxy, recognised by its published CIDRs and allowed only for
CLOUDPHONE_PATHS. If it forwards the phone's IP, that must be a Malaysian
carrier, like with Opera.
"""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass

from ..config import Settings

log = logging.getLogger("portal.edge")

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
CLOUDPHONE_PATHS = ("/cp", "/login")


def cloudphone_path(path: str) -> bool:
    return any(path == p or path.startswith(p + "/") for p in CLOUDPHONE_PATHS)


def parse_ip(v: str | None) -> IPAddr | None:
    try:
        ip = ipaddress.ip_address((v or "").strip().strip('"').strip("[]"))
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def _header(scope, name: bytes) -> str:
    vals = [v.decode("latin-1") for k, v in scope.get("headers", []) if k == name]
    return ",".join(vals)


def client_ip(scope, settings: Settings) -> IPAddr | None:
    """The IP that connected to our reverse proxy. X-Forwarded-For is only
    honoured from trusted proxies, walking right-to-left past trusted hops."""
    peer = parse_ip((scope.get("client") or ("",))[0])
    if peer is None:
        return None
    nets = settings.trusted_proxy_nets
    if not any(peer in n for n in nets):
        return peer
    hops = [h.strip() for h in _header(scope, b"x-forwarded-for").split(",") if h.strip()]
    for hop in reversed(hops):
        ip = parse_ip(hop)
        if ip is None:
            return peer
        if not any(ip in n for n in nets):
            return ip
    return peer


@dataclass
class Origin:
    peer: IPAddr | None  # connected to our edge
    client: IPAddr | None  # the phone's carrier IP (via Opera's XFF, or == peer)
    via_opera: bool
    carrier: bool
    local: bool  # peer is a private/LAN address (not via Opera)
    opera_headers: bool
    via_cloudphone: bool = False
    cloudphone_ua: bool = False  # UA says Cloud Phone/Puffin (diagnostics only, spoofable)

    @property
    def key(self) -> str:
        ip = self.client or self.peer
        return str(ip) if ip else "?"


class Edge:
    def __init__(self, s: Settings):
        self.s = s
        self._reader = None
        self._asn_cache: dict[str, int | None] = {}
        if s.asn_db_path and s.asn_db_path.is_file():
            try:
                import maxminddb

                self._reader = maxminddb.open_database(str(s.asn_db_path))
            except Exception as e:  # pragma: no cover
                log.error("ASN database unusable: %s", e)
        self.ready = self._reader is not None or bool(s.opera_cidrs and s.carrier_cidrs)
        if s.edge_filter and not self.ready:
            log.error("EDGE FILTER ON BUT NO ASN DB/CIDRS: every request will be refused (fail closed)")

    def asn(self, ip: IPAddr) -> int | None:
        if self._reader is None:
            return None
        k = str(ip)
        if k not in self._asn_cache:
            if len(self._asn_cache) > 8192:
                self._asn_cache.clear()
            try:
                self._asn_cache[k] = (self._reader.get(k) or {}).get("autonomous_system_number")
            except Exception:
                return None
        return self._asn_cache[k]

    def asn_info(self, ip: IPAddr | None) -> tuple[int | None, str]:
        """ASN and its owner's name, for the security dashboard."""
        if self._reader is None or ip is None:
            return None, ""
        try:
            r = self._reader.get(str(ip)) or {}
        except Exception:
            return None, ""
        return r.get("autonomous_system_number"), str(r.get("autonomous_system_organization") or "")[:40]

    def is_opera(self, ip: IPAddr) -> bool:
        return any(ip in n for n in self.s.opera_nets) or self.asn(ip) in self.s.opera_asns

    def is_cloudphone(self, ip: IPAddr) -> bool:
        return self.s.cloudphone_enabled and any(ip in n for n in self.s.cloudphone_nets)

    def is_carrier(self, ip: IPAddr) -> bool:
        return any(ip in n for n in self.s.carrier_nets) or self.asn(ip) in self.s.carrier_asns

    def classify(self, scope) -> Origin:
        peer = client_ip(scope, self.s)
        via_opera = peer is not None and peer.is_global and self.is_opera(peer)
        via_cp = peer is not None and not via_opera and peer.is_global and self.is_cloudphone(peer)
        client = peer
        if via_cp:
            client = None
            for hop in _header(scope, b"x-orig-forwarded-for").split(","):
                ip = parse_ip(hop)
                if ip is not None and ip.is_global and not self.is_cloudphone(ip):
                    client = ip  # the phone, if CloudMosa forwards it
                    break
        if via_opera:
            client = None
            for hop in _header(scope, b"x-orig-forwarded-for").split(","):
                ip = parse_ip(hop)
                if ip is not None and ip.is_global:
                    client = ip  # Opera: first non-internal entry = the phone
                    break
        ua = _header(scope, b"user-agent")
        opera_headers = (
            "opera" in _header(scope, b"via").lower()
            or bool(_header(scope, b"x-operamini-phone-ua") or _header(scope, b"x-operamini-phone"))
            or "Opera Mini" in ua
        )
        return Origin(
            peer=peer,
            client=client,
            via_opera=via_opera,
            carrier=client is not None and client.is_global and self.is_carrier(client),
            local=peer is not None and not via_opera and (peer.is_private or peer.is_loopback),
            opera_headers=opera_headers,
            via_cloudphone=via_cp,
            cloudphone_ua="Cloud Phone" in ua or "Puffin" in ua,
        )

    def allowed(self, o: Origin, media: bool, path: str = "") -> tuple[bool, str]:
        if not self.s.edge_filter:
            return True, "filter off"
        if self.s.allow_private_ips and o.local:
            return True, "lan"
        if o.via_cloudphone:
            if media or not cloudphone_path(path):
                return False, "cloud phone: path not allowed"
            if o.client is None:
                return True, "cloud phone"  # CloudMosa did not forward the phone's IP
            return (o.carrier, "cloud phone+carrier" if o.carrier else "cloud phone client not MY carrier")
        if not self.ready:
            return False, "no asn data"
        if media:
            if o.via_opera and not self.s.media_allow_via_opera:
                return False, "media via opera"
            return (o.carrier, "carrier" if o.carrier else "media not from MY carrier")
        if not o.via_opera:
            if o.cloudphone_ua:
                return False, "cloud phone from unlisted range (add PORTAL_CLOUDPHONE_CIDRS)"
            return False, "html not via opera"
        if self.s.opera_require_header and not o.opera_headers:
            return False, "no opera headers"
        return (o.carrier, "opera+carrier" if o.carrier else "opera client not MY carrier")
