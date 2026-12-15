"""Homelab health, read from data/host-health.json.

The container can't (and shouldn't) see the host, so scripts/host-health.py
runs from the Pi user's crontab every 5 minutes and writes that file. This
module only turns it into OK / WARN / BAD lines.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass

from ..config import Settings

OK, WARN, BAD = "ok", "warn", "bad"
_RANK = {OK: 0, WARN: 1, BAD: 2}

# vcgencmd get_throttled bits
_NOW = {0: "under-voltage", 1: "CPU capped", 2: "throttled", 3: "temp limit"}
_PAST = {16: "under-voltage", 17: "CPU capped", 18: "throttled", 19: "temp limit"}


@dataclass
class Line:
    level: str
    label: str
    value: str


def decode_throttled(hexval: str) -> tuple[list[str], list[str]]:
    try:
        v = int(str(hexval), 16)
    except ValueError:
        return [], []
    return ([n for b, n in _NOW.items() if v >> b & 1], [n for b, n in _PAST.items() if v >> b & 1])


class HealthService:
    def __init__(self, settings: Settings):
        self.path = settings.health_file
        self.stale_s = settings.health_stale_min * 60
        self.clock = time.time

    def read(self) -> dict | None:
        try:
            d = json.loads(self.path.read_text())
            return d if isinstance(d, dict) else None
        except (OSError, ValueError):
            return None

    def report(self) -> tuple[list[tuple[str, list[Line]]], dict | None]:
        d = self.read()
        if d is None:
            return [("Collector", [Line(BAD, "No data", "run scripts/install-health-cron.sh on the Pi")])], None
        sec: list[tuple[str, list[Line]]] = []

        sysl: list[Line] = []
        age = self.clock() - float(d.get("ts") or 0)
        if age > self.stale_s:
            sysl.append(Line(WARN, "Data", f"{int(age // 60)} min old: is the cron job running?"))
        now, past = decode_throttled(d.get("throttled", "0x0"))
        if now:
            sysl.append(Line(BAD, "Power", ", ".join(now) + " NOW: replace the power supply"))
        elif past:
            sysl.append(Line(WARN, "Power", ", ".join(past) + " since boot: weak power supply"))
        else:
            sysl.append(Line(OK, "Power", "OK"))
        t = d.get("temp_c")
        if t is not None:
            sysl.append(Line(OK if t < 70 else WARN if t < 80 else BAD, "Temp", f"{t:.0f} C"))
        disk = d.get("disk_pct")
        if disk is not None:
            sysl.append(Line(OK if disk < 80 else WARN if disk < 90 else BAD, "Disk",
                             f"{disk}% used, {d.get('disk_free_gb', '?')} GB free"))
        mem = d.get("mem_avail_mb")
        if mem is not None:
            sysl.append(Line(OK if mem >= 100 else WARN, "RAM free", f"{mem} of {d.get('mem_total_mb', '?')} MB"))
        load = d.get("load1")
        if load is not None:
            sysl.append(Line(OK if load < 4 else WARN, "Load", f"{load:.2f}"))
        up = int(d.get("uptime_s") or 0)
        sysl.append(Line(OK, "Up", f"{up // 86400} d {up % 86400 // 3600} h"))
        sec.append((str(d.get("host") or "Pi")[:20], sysl))

        hard: list[Line] = []
        u = d.get("updates") or {}
        if u.get("security"):
            hard.append(Line(WARN, "Security updates", f"{u['security']} pending"))
        hard.append(Line(OK if not u.get("total") else WARN if u.get("total", 0) > 20 else OK,
                         "Updates", f"{u.get('total', 0)} pending"))
        if d.get("reboot_required"):
            hard.append(Line(WARN, "Reboot", "required by " + ", ".join(d.get("reboot_pkgs") or [])[:60]))
        hard.append(Line(OK if d.get("unattended") else WARN, "Auto security updates",
                         "on" if d.get("unattended") else "OFF: run harden-pi.sh"))
        hard.append(Line(OK if d.get("ssh_hardened") else WARN, "SSH hardening",
                         "applied" if d.get("ssh_hardened") else "not applied: run harden-pi.sh"))
        hard.append(Line(OK if d.get("firewall") else WARN, "LAN-only firewall",
                         "active" if d.get("firewall") else "inactive: run harden-pi.sh"))
        ssh = d.get("ssh") or {}
        fails = int(ssh.get("failed_24h") or 0)
        top = ", ".join(f"{ip} x{n}" for ip, n in (ssh.get("top") or [])[:3])
        hard.append(Line(OK if not fails else WARN, "SSH failed logins 24h", f"{fails}" + (f" ({top})" if top else "")))
        hard.append(Line(OK, "SSH logins 24h", str(int(ssh.get("accepted_24h") or 0))))
        sec.append(("Security", hard))

        cont = []
        for c in (d.get("containers") or [])[:14]:
            state, status = str(c.get("state", "")), str(c.get("status", ""))
            if state == "running":
                lvl = BAD if "unhealthy" in status else WARN if "starting" in status else OK
            elif state == "exited" and status.startswith("Exited (0)"):
                lvl = OK  # finished cleanly (one-off/test container)
            else:
                lvl = BAD  # crashed, restarting, dead
            cont.append(Line(lvl, str(c.get("name", "?"))[:24], status[:40]))
        if cont:
            sec.append(("Containers", cont))

        ph = d.get("pihole") or {}
        if ph.get("error"):
            sec.append(("Pi-hole", [Line(WARN, "Stats", str(ph["error"])[:60])]))
        elif ph:
            pl = [Line(OK, "Queries", f"{ph.get('total', 0)}, {ph.get('blocked', 0)} blocked ({ph.get('pct', 0):.1f}%)")]
            for dom, n in (ph.get("top_blocked") or [])[:5]:
                pl.append(Line(OK, str(dom)[:40], str(n)))
            sec.append(("Pi-hole", pl))

        kuma = d.get("kuma")
        if isinstance(kuma, dict) and kuma.get("error"):
            sec.append(("Uptime Kuma", [Line(WARN, "Monitors", str(kuma["error"])[:60])]))
        elif isinstance(kuma, list):
            kl = []
            for m in kuma[:14]:
                if not m.get("active"):
                    continue
                s = m.get("status")
                kl.append(Line(OK if s == 1 else BAD if s == 0 else WARN, str(m.get("name", "?"))[:24],
                               {1: "up", 0: "DOWN", 2: "pending", 3: "maintenance"}.get(s, "no data")))
            sec.append(("Uptime Kuma", kl or [Line(OK, "Monitors", "none active")]))
        return sec, d

    def summary(self) -> tuple[str, str]:
        """(worst level, short text) for the Security menu."""
        sections, d = self.report()
        lines = [ln for _, ls in sections for ln in ls]
        if d is None:
            return BAD, "no data yet"
        bad = sum(ln.level == BAD for ln in lines)
        warn = sum(ln.level == WARN for ln in lines)
        if bad:
            return BAD, f"{bad} problem{'s' * (bad > 1)}, {warn} warning{'s' * (warn != 1)}"
        if warn:
            return WARN, f"{warn} warning{'s' * (warn > 1)}"
        return OK, "all OK"
