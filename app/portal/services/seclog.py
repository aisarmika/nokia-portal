"""Security events (logins, wrong codes, Panic...) and scanner stats.

Scanner data is attacker-controlled (IPs, paths), so everything is capped,
sanitised here and only rendered through autoescaped templates. Persisted to
data/seclog.json, at most every 30 s (and on shutdown) so a flood of refused
requests can't hammer the SD card.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from ..security.edge import Edge, parse_ip

log = logging.getLogger("portal.seclog")

MAX_EVENTS = 300
MAX_RECENT = 100
MAX_IPS = 400
MAX_PATHS = 200
PATHS_PER_IP = 5
DAYS = 14
SAVE_EVERY_S = 30

LABELS = {
    "login": "Login",
    "login_fail": "Wrong code",
    "lockout": "LOCKED OUT (15 min)",
    "backup": "Backup code used",
    "stepup": "Step-up OK",
    "panic": "PANIC",
    "hijack": "Cookie used from another network: killed",
    "kill": "Session ended from log",
}
ALERT = {"login_fail", "lockout", "backup", "hijack", "panic"}

_UNSAFE = re.compile(r"[^\x21-\x7e]")


def clean_path(p: str) -> str:
    p = _UNSAFE.sub("?", p or "/")
    return p if len(p) <= 60 else p[:59] + "~"


class SecLog:
    def __init__(self, path: Path | None, edge: Edge, tz: str):
        self.path = path
        self.edge = edge
        self.tz = ZoneInfo(tz)
        self.clock = time.time
        self.events: deque[list] = deque(maxlen=MAX_EVENTS)  # [t, kind, ip, org, detail]
        self.recent: deque[list] = deque(maxlen=MAX_RECENT)  # [t, ip, path, why]
        self.ips: dict[str, dict] = {}
        self.paths: dict[str, int] = {}
        self.daily: dict[str, int] = {}
        self._saved = 0.0
        self._dirty = False
        self._load()

    # ---- recording ---------------------------------------------------------------
    def event(self, kind: str, ip: str = "", detail: str = "") -> None:
        _, org = self.edge.asn_info(parse_ip(ip)) if ip else (None, "")
        self.events.append([self.clock(), kind, str(ip)[:45], org, str(detail)[:80]])
        self._touch(force=True)

    def refused(self, ip: str, path: str, why: str) -> None:
        now = self.clock()
        ip = str(ip)[:45]
        path = clean_path(path)
        rec = self.ips.get(ip)
        if rec is None:
            if len(self.ips) >= MAX_IPS:
                del self.ips[min(self.ips, key=lambda k: self.ips[k]["last"])]
            asn, org = self.edge.asn_info(parse_ip(ip))
            rec = self.ips[ip] = {"n": 0, "first": now, "last": now, "asn": asn, "org": org, "why": why, "paths": {}}
        rec["n"] += 1
        rec["last"] = now
        if path in rec["paths"] or len(rec["paths"]) < PATHS_PER_IP:
            rec["paths"][path] = rec["paths"].get(path, 0) + 1
        if path in self.paths or len(self.paths) < MAX_PATHS:
            self.paths[path] = self.paths.get(path, 0) + 1
        day = self.day(now)
        self.daily[day] = self.daily.get(day, 0) + 1
        if len(self.daily) > DAYS:
            for k in sorted(self.daily)[:-DAYS]:
                del self.daily[k]
        self.recent.append([now, ip, path, why])
        self._touch()

    # ---- queries -------------------------------------------------------------------
    def day(self, t: float) -> str:
        return datetime.fromtimestamp(t, self.tz).strftime("%Y-%m-%d")

    def today(self) -> int:
        return self.daily.get(self.day(self.clock()), 0)

    def last_days(self, n: int = 7) -> list[tuple[str, int]]:
        out = []
        now = self.clock()
        for i in range(n):
            t = now - i * 86400
            out.append((datetime.fromtimestamp(t, self.tz).strftime("%a"), self.daily.get(self.day(t), 0)))
        return out

    def top_ips(self, n: int = 8) -> list[tuple[str, dict]]:
        return sorted(self.ips.items(), key=lambda kv: kv[1]["n"], reverse=True)[:n]

    def top_paths(self, n: int = 10) -> list[tuple[str, int]]:
        return sorted(self.paths.items(), key=lambda kv: kv[1], reverse=True)[:n]

    def last(self, kind: str) -> list | None:
        return next((e for e in reversed(self.events) if e[1] == kind), None)

    def count(self, kinds: set[str], since: float) -> int:
        return sum(1 for e in self.events if e[1] in kinds and e[0] >= since)

    def newest_events(self) -> list[list]:
        return list(reversed(self.events))

    # ---- persistence ---------------------------------------------------------------
    def _touch(self, force: bool = False) -> None:
        self._dirty = True
        if force or self.clock() - self._saved >= SAVE_EVERY_S:
            self.save()

    def flush(self) -> None:
        if self._dirty:
            self.save()

    def save(self) -> None:
        self._saved = self.clock()
        self._dirty = False
        if self.path is None:
            return
        data = {
            "events": list(self.events), "recent": list(self.recent), "ips": self.ips,
            "paths": self.paths, "daily": self.daily,
        }
        tmp = self.path.with_suffix(".tmp")
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, separators=(",", ":"))
            os.replace(tmp, self.path)
        except OSError:
            log.exception("could not save %s", self.path)

    def _load(self) -> None:
        if self.path is None or not self.path.exists():
            return
        try:
            d = json.loads(self.path.read_text())
            self.events.extend(d.get("events", [])[-MAX_EVENTS:])
            self.recent.extend(d.get("recent", [])[-MAX_RECENT:])
            self.ips = dict(list(d.get("ips", {}).items())[:MAX_IPS])
            self.paths = dict(list(d.get("paths", {}).items())[:MAX_PATHS])
            self.daily = {k: int(v) for k, v in d.get("daily", {}).items()}
        except (OSError, ValueError, TypeError, AttributeError):
            log.error("%s unreadable: starting a fresh security log", self.path)
