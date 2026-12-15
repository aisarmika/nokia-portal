#!/usr/bin/env python3
"""Collect Pi health for the portal's Security -> Homelab health page.

Runs as your normal Pi user from crontab (scripts/install-health-cron.sh),
no sudo: needs only the docker and adm groups. Writes
~/nokia-portal/data/host-health.json, which the portal container reads.
Every section is best-effort; a failure is recorded, never fatal.
Read-only: it changes nothing on the Pi, in Pi-hole or in Uptime Kuma.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "data" / "host-health.json"
PIHOLE = os.environ.get("HEALTH_PIHOLE_CONTAINER", "pihole")
KUMA = os.environ.get("HEALTH_KUMA_CONTAINER", "uptime-kuma")


def run(*cmd: str, timeout: int = 20) -> str:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=True).stdout


def section(errors: list, name: str, fn):
    try:
        return fn()
    except Exception as e:  # noqa: BLE001 - best effort per section
        errors.append(f"{name}: {type(e).__name__}: {str(e)[:120]}")
        return None


def system(d: dict) -> None:
    d["uptime_s"] = int(float(Path("/proc/uptime").read_text().split()[0]))
    d["load1"] = os.getloadavg()[0]
    mem = {k: int(v.split()[0]) for k, v in (ln.split(":", 1) for ln in Path("/proc/meminfo").read_text().splitlines())}
    d["mem_total_mb"], d["mem_avail_mb"] = mem["MemTotal"] // 1024, mem["MemAvailable"] // 1024
    du = shutil.disk_usage("/")
    d["disk_pct"] = round(du.used * 100 / du.total)
    d["disk_free_gb"] = round(du.free / 1e9, 1)
    d["temp_c"] = int(Path("/sys/class/thermal/thermal_zone0/temp").read_text()) / 1000


def throttled() -> str:
    out = run("vcgencmd", "get_throttled")  # needs the video group
    return out.strip().split("=", 1)[1]


def updates() -> dict:
    out = subprocess.run(["apt", "list", "--upgradable"], capture_output=True, text=True, timeout=60).stdout
    pkgs = [ln for ln in out.splitlines() if "[upgradable from" in ln]
    sec = [p for p in pkgs if "-security" in p.split()[0]]
    return {"total": len(pkgs), "security": len(sec), "names": [p.split("/")[0] for p in (sec or pkgs)[:10]]}


def ssh() -> dict:
    out = run("journalctl", "-u", "ssh", "-u", "sshd", "--since", "-24h", "--no-pager", "-o", "cat", timeout=40)
    fails = Counter()
    ok = 0
    for ln in out.splitlines():
        if "Accepted " in ln:
            ok += 1
        elif "Failed password" in ln or "Invalid user" in ln or "authentication failure" in ln:
            m = re.search(r"from (\S+)", ln) or re.search(r"rhost=(\S+)", ln)
            fails[m.group(1) if m else "?"] += 1
    return {"failed_24h": sum(fails.values()), "accepted_24h": ok, "top": fails.most_common(3)}


def containers() -> list:
    out = run("docker", "ps", "-a", "--format", "{{.Names}}\t{{.State}}\t{{.Status}}")
    rows = [ln.split("\t") for ln in out.splitlines() if ln.count("\t") == 2]
    return [{"name": n, "state": s, "status": st} for n, s, st in sorted(rows)]


def pihole() -> dict:
    s = json.loads(run("docker", "exec", PIHOLE, "pihole", "api", "stats/summary"))["queries"]
    top = json.loads(run("docker", "exec", PIHOLE, "pihole", "api", "stats/top_domains?blocked=true&count=5"))
    return {"total": s["total"], "blocked": s["blocked"], "pct": float(s["percent_blocked"]),
            "top_blocked": [[x["domain"], x["count"]] for x in top.get("domains", [])][:5]}


def kuma() -> list:
    q = ("select m.name, m.active, (select status from heartbeat h where h.monitor_id=m.id "
         "order by time desc limit 1), (select time from heartbeat h where h.monitor_id=m.id "
         "order by time desc limit 1) from monitor m order by m.name")
    out = run("docker", "exec", KUMA, "sqlite3", "-readonly", "-separator", "\t", "/app/data/kuma.db", q)
    res = []
    for ln in out.splitlines():
        p = ln.split("\t")
        if len(p) == 4:
            res.append({"name": p[0], "active": p[1] == "1", "status": int(p[2]) if p[2] else None, "time": p[3]})
    return res


def hardening(d: dict) -> None:
    auto = Path("/etc/apt/apt.conf.d/20auto-upgrades")
    d["unattended"] = auto.is_file() and 'Unattended-Upgrade "1"' in auto.read_text()
    d["ssh_hardened"] = Path("/etc/ssh/sshd_config.d/10-hardening.conf").exists()
    r = subprocess.run(["systemctl", "is-active", "lan-only-firewall"], capture_output=True, text=True, timeout=10)
    d["firewall"] = r.stdout.strip() == "active"
    rr = Path("/var/run/reboot-required")
    d["reboot_required"] = rr.exists()
    pk = Path("/var/run/reboot-required.pkgs")
    d["reboot_pkgs"] = pk.read_text().split()[:5] if pk.exists() else []


def main() -> None:
    errors: list[str] = []
    d: dict = {"ts": time.time(), "host": socket.gethostname()}
    section(errors, "system", lambda: system(d))
    d["throttled"] = section(errors, "throttled", throttled) or "0x0"
    d["updates"] = section(errors, "updates", updates) or {}
    d["ssh"] = section(errors, "ssh", ssh) or {}
    d["containers"] = section(errors, "docker", containers) or []
    d["pihole"] = section(errors, "pihole", pihole) or {"error": "stats unavailable"}
    d["kuma"] = section(errors, "kuma", kuma)
    if d["kuma"] is None:
        d["kuma"] = {"error": "monitors unavailable"}
    section(errors, "hardening", lambda: hardening(d))
    d["errors"] = errors
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)  # group = portal container's gid
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, OUT)
    if errors and sys.stdout.isatty():
        print("\n".join(errors))


if __name__ == "__main__":
    main()
