"""Exploited-vulnerability watch.

Source of truth: CISA's Known Exploited Vulnerabilities (KEV) catalogue, i.e.
bugs attackers are using right now (~1.9 MB JSON, updated most weekdays).
Matched against your stack in config/stack.toml. A CVE lookup adds FIRST's
EPSS (chance of exploitation in the next 30 days) and NVD's CVSS score.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import tomllib
from collections import OrderedDict
from dataclasses import asdict, dataclass
from datetime import date, timedelta
from pathlib import Path

from starlette.concurrency import run_in_threadpool

from ..config import Settings
from .http import FetchError, Http

log = logging.getLogger("portal.vulns")

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
EPSS_URL = "https://api.first.org/data/v1/epss?cve={}"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}"

# Work stack defaults (DevSecOps / cloud / infra). config/stack.toml overrides.
DEFAULT_STACK: dict[str, list[str]] = {
    "CI/CD & code": ["jenkins", "gitlab", "github", "teamcity", "jetbrains", "atlassian", "jfrog",
                     "sonatype", "sonarqube", "argo", "harbor", "vite", "npm", "hashicorp"],
    "Containers & k8s": ["kubernetes", "docker", "containerd", "runc", "rancher", "openshift", "helm",
                         "istio", "envoy", "linux kernel"],
    "Cloud & identity": ["amazon", "aws", "azure", "google cloud", "oracle cloud", "cloudflare", "okta",
                         "vmware", "citrix", "nutanix", "microsoft entra", "keycloak"],
    "Network edge": ["fortinet", "palo alto", "ivanti", "cisco", "f5", "juniper", "sonicwall", "check point",
                     "netscaler", "zyxel", "openvpn", "pulse secure", "sophos"],
    "Web & runtime": ["nginx", "apache http", "tomcat", "struts", "activemq", "log4j", "spring", "openssl",
                      "openssh", "node.js", "php", "python", "iis", "exchange", "sharepoint"],
    "Data & ops": ["redis", "elastic", "grafana", "postgresql", "mysql", "mongodb", "veeam", "commvault",
                   "moveit", "zabbix", "prometheus", "splunk"],
    "Home lab": ["debian", "openwrt", "pi-hole", "caddy", "tailscale", "raspberry"],
}


@dataclass
class Vuln:
    cve: str
    vendor: str
    product: str
    name: str
    added: str  # YYYY-MM-DD
    due: str
    ransomware: bool
    desc: str
    action: str
    cwes: str


def _term(word: str) -> re.Pattern:
    return re.compile(r"(?<![a-z0-9])" + re.escape(word.lower()) + r"(?![a-z0-9])")


def load_stack(path: Path) -> dict[str, list[str]]:
    raw = DEFAULT_STACK
    if path.is_file():
        try:
            with open(path, "rb") as f:
                raw = tomllib.load(f).get("stack") or DEFAULT_STACK
        except (OSError, tomllib.TOMLDecodeError) as e:
            log.error("stack file %s unreadable (%s): using defaults", path, e)
    out: dict[str, list[str]] = {}
    for group, words in list(raw.items())[:12]:
        if isinstance(words, list):
            ws = [str(w).strip().lower()[:40] for w in words if str(w).strip()]
            if ws:
                out[str(group)[:30]] = ws[:60]
    return out or DEFAULT_STACK


def _parse_kev(data: bytes) -> tuple[str, list[Vuln]]:
    d = json.loads(data)
    out = []
    for v in d.get("vulnerabilities", []):
        cve = str(v.get("cveID", ""))
        if not CVE_RE.match(cve):
            continue
        out.append(Vuln(
            cve=cve, vendor=str(v.get("vendorProject", ""))[:40], product=str(v.get("product", ""))[:60],
            name=str(v.get("vulnerabilityName", ""))[:160], added=str(v.get("dateAdded", ""))[:10],
            due=str(v.get("dueDate", ""))[:10], ransomware=str(v.get("knownRansomwareCampaignUse", "")) == "Known",
            desc=str(v.get("shortDescription", ""))[:700], action=str(v.get("requiredAction", ""))[:300],
            cwes=", ".join(str(c) for c in (v.get("cwes") or [])[:3]),
        ))
    out.sort(key=lambda x: (x.added, x.cve), reverse=True)
    return str(d.get("catalogVersion", ""))[:20], out


class VulnService:
    def __init__(self, settings: Settings, http: Http):
        self.s = settings
        self.http = http
        self.stack = load_stack(settings.stack_file)
        self._terms = [(g, w, _term(w)) for g, ws in self.stack.items() for w in ws]
        self.cache = settings.cache_dir / "kev.json"
        self.seen_file = settings.cache_dir / "kev-seen.txt"
        self.items: list[Vuln] = []
        self.version = ""
        self.fetched = 0.0
        self.clock = time.time
        self._lock = asyncio.Lock()
        self._epss: dict[str, tuple[float, tuple[float, float] | None]] = {}
        self._nvd: OrderedDict[str, dict | None] = OrderedDict()
        self._match: dict[str, tuple[str, str] | None] = {}
        self._load_cache()

    # ---- KEV ---------------------------------------------------------------------
    def _load_cache(self) -> None:
        try:
            d = json.loads(self.cache.read_text())
            self.items = [Vuln(**v) for v in d["items"]]
            self.version, self.fetched = d["version"], float(d["fetched"])
        except (OSError, ValueError, KeyError, TypeError):
            pass

    def _save_cache(self) -> None:
        try:
            self.cache.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.cache.with_suffix(".tmp")
            tmp.write_text(json.dumps({"version": self.version, "fetched": self.fetched,
                                       "items": [asdict(v) for v in self.items]}, separators=(",", ":")))
            tmp.replace(self.cache)
        except OSError:
            log.exception("could not cache KEV")

    @property
    def stale(self) -> bool:
        return self.clock() - self.fetched > self.s.kev_refresh_h * 3600

    async def ensure(self, refresh: bool = False) -> None:
        """Refresh the catalogue if stale. Serves the cached copy on failure;
        raises FetchError only if there is nothing at all."""
        if self.items and not self.stale and not refresh:
            return
        async with self._lock:
            if self.items and not self.stale and not refresh:
                return
            try:
                _, data = await self.http.get_public(self.s.kev_url, max_bytes=12 * 1024 * 1024)
                version, items = await run_in_threadpool(_parse_kev, data)
                if not items:
                    raise FetchError("empty catalogue")
                self.version, self.items, self.fetched = version, items, self.clock()
                self._match.clear()
                await run_in_threadpool(self._save_cache)
                log.info("KEV %s: %d entries", version, len(items))
            except (FetchError, ValueError, KeyError) as e:
                log.warning("KEV refresh failed: %s", e)
                if not self.items:
                    raise FetchError(str(e)) from e

    async def refresher(self) -> None:  # pragma: no cover (background loop)
        while True:
            try:
                await self.ensure()
            except FetchError:
                pass
            await asyncio.sleep(max(1800, self.s.kev_refresh_h * 3600))

    def match(self, v: Vuln) -> tuple[str, str] | None:
        """(stack group, matched word) or None."""
        if v.cve not in self._match:
            hay = f"{v.vendor} {v.product}".lower()
            self._match[v.cve] = next(((g, w) for g, w, rx in self._terms if rx.search(hay)), None)
        return self._match[v.cve]

    def mine(self) -> list[Vuln]:
        return [v for v in self.items if self.match(v)]

    def recent(self, days: int = 30) -> list[Vuln]:
        cut = (date.today() - timedelta(days=days)).isoformat()
        return [v for v in self.items if v.added >= cut]

    def get(self, cve: str) -> Vuln | None:
        return next((v for v in self.items if v.cve == cve), None)

    # ---- "new since you last looked" -------------------------------------------------
    def seen(self) -> str:
        """Newest dateAdded you've seen (default: a week ago)."""
        try:
            s = self.seen_file.read_text().strip()[:10]
            if s:
                return s
        except OSError:
            pass
        return (date.today() - timedelta(days=7)).isoformat()

    def new_for_me(self) -> int:
        s = self.seen()
        return sum(1 for v in self.mine() if v.added > s)

    def mark_seen(self) -> None:
        if self.items:
            try:
                self.seen_file.parent.mkdir(parents=True, exist_ok=True)
                self.seen_file.write_text(self.items[0].added)
            except OSError:
                pass

    # ---- per-CVE enrichment -----------------------------------------------------------
    async def epss(self, cve: str) -> tuple[float, float] | None:
        hit = self._epss.get(cve)
        if hit and self.clock() - hit[0] < 12 * 3600:
            return hit[1]
        val = None
        try:
            _, data = await self.http.get_public(EPSS_URL.format(cve), max_bytes=64 * 1024)
            rows = json.loads(data).get("data") or []
            if rows:
                val = (float(rows[0]["epss"]), float(rows[0]["percentile"]))
        except (FetchError, ValueError, KeyError, TypeError) as e:
            log.info("EPSS %s failed: %s", cve, e)
            return None
        if len(self._epss) > 500:
            self._epss.clear()
        self._epss[cve] = (self.clock(), val)
        return val

    async def nvd(self, cve: str) -> dict | None:
        if cve in self._nvd:
            return self._nvd[cve]
        try:
            _, data = await self.http.get_public(NVD_URL.format(cve), max_bytes=2 * 1024 * 1024)
            vulns = json.loads(data).get("vulnerabilities") or []
        except (FetchError, ValueError) as e:
            log.info("NVD %s failed: %s", cve, e)
            return None  # not cached: try again next time
        out = None
        if vulns:
            c = vulns[0].get("cve", {})
            m = c.get("metrics", {})
            score = sev = None
            ver = ""
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if m.get(key):
                    cd = m[key][0].get("cvssData", {})
                    score = cd.get("baseScore")
                    sev = cd.get("baseSeverity") or m[key][0].get("baseSeverity")
                    ver = key.removeprefix("cvssMetricV")
                    break
            desc = next((x.get("value", "") for x in c.get("descriptions", []) if x.get("lang") == "en"), "")
            out = {
                "score": score, "severity": str(sev or "")[:10], "cvss": ver,
                "desc": str(desc)[:600], "published": str(c.get("published", ""))[:10],
                "status": str(c.get("vulnStatus", ""))[:20],
            }
        self._nvd[cve] = out
        while len(self._nvd) > 100:
            self._nvd.popitem(last=False)
        return out
