#!/usr/bin/env bash
# Run host-health.py every 5 minutes from YOUR crontab (no sudo, no root).
# It feeds Security -> Homelab health. Remove with: crontab -l | grep -v host-health.py | crontab -
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
line="*/5 * * * * /usr/bin/python3 $here/host-health.py >/dev/null 2>&1"
if crontab -l 2>/dev/null | grep -qF "host-health.py"; then
  echo "already installed:"; crontab -l | grep -F host-health.py
else
  { crontab -l 2>/dev/null || true; echo "$line"; } | crontab -
  echo "installed: $line"
fi
/usr/bin/python3 "$here/host-health.py" && echo "first run OK: $(dirname "$here")/data/host-health.json"
