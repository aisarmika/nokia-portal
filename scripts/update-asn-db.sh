#!/usr/bin/env bash
# Download this month's DB-IP ASN Lite database to data/asn.mmdb.
# (Attribution: IP to ASN data by DB-IP, https://db-ip.com, CC BY 4.0.)
# Then refresh the optional Caddy silent-drop list and restart.
set -euo pipefail
cd "$(dirname "$0")/.."
month=$(date -u +%Y-%m)
tmp=$(mktemp)
curl -fsSL "https://download.db-ip.com/free/dbip-asn-lite-${month}.mmdb.gz" -o "$tmp.gz" \
  || curl -fsSL "https://download.db-ip.com/free/dbip-asn-lite-$(date -u -d '-1 month' +%Y-%m).mmdb.gz" -o "$tmp.gz"
gunzip -c "$tmp.gz" > "$tmp"
if [[ -w data ]]; then install -m 0640 "$tmp" data/asn.mmdb; chgrp "$(stat -c %g data)" data/asn.mmdb
else sudo install -m 0640 -o "$(stat -c %u data)" -g "$(stat -c %g data)" "$tmp" data/asn.mmdb; fi
rm -f "$tmp" "$tmp.gz"
echo "data/asn.mmdb updated ($month)."
if docker compose ps --status running app >/dev/null 2>&1 && [[ -f deploy/caddy/edge-allow.caddy ]]; then
  docker compose restart app
  docker compose exec -T app python -m portal.cli edge-cidrs > deploy/caddy/edge-allow.caddy
  docker compose restart caddy
fi
