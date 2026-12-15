#!/usr/bin/env bash
# First-time setup on the Pi: data dirs + owners, secrets in .env, ASN database.
set -euo pipefail
cd "$(dirname "$0")/.."

touch .env 2>/dev/null || true
uid=$(grep -E '^PORTAL_UID=' .env 2>/dev/null | cut -d= -f2 | cut -d' ' -f1); uid=${uid:-1000}
gid=$(grep -E '^PORTAL_GID=' .env 2>/dev/null | cut -d= -f2 | cut -d' ' -f1); gid=${gid:-1000}

mkdir -p data/uploads data/cache data/telegram data/spotify data/threads \
         data/librespot data/whatsapp/storages data/whatsapp/statics data/uploads/bluetooth
if [[ "$uid" == "$(id -u)" ]]; then
  chmod 750 data data/uploads                      # app runs as you
elif [[ "$gid" == "$(id -g)" ]]; then
  # App runs as another uid but in your group: no sudo needed. setgid keeps new files in the group.
  chmod -R g+rwX data && find data -type d -exec chmod g+s {} + && chmod o-rwx data
else
  sudo chown -R "$uid:$gid" data && sudo chmod 750 data data/uploads
fi
# librespot (optional Spotify profile) runs as 10002.
sudo -n chown -R 10002:10002 data/librespot 2>/dev/null \
  || echo "note: before enabling Spotify run: sudo chown -R 10002:10002 data/librespot"

if ! grep -qE '^PORTAL_TOTP_SECRET=[A-Z2-7]{16,}' .env; then
  [[ -s .env ]] || cp .env.example .env
  chmod 600 .env
  totp=$(python3 -c "import base64,secrets;print(base64.b32encode(secrets.token_bytes(20)).decode().rstrip('='))")
  hex() { python3 -c "import secrets;print(secrets.token_hex($1))"; }
  sed -i \
    -e "s|^PORTAL_TOTP_SECRET=.*|PORTAL_TOTP_SECRET=$totp|" \
    -e "s|^ICECAST_SOURCE_PASSWORD=.*|ICECAST_SOURCE_PASSWORD=$(hex 16)|" \
    -e "s|^ICECAST_ADMIN_PASSWORD=.*|ICECAST_ADMIN_PASSWORD=$(hex 16)|" \
    -e "s|^PORTAL_WHATSAPP_BASIC_AUTH=.*|PORTAL_WHATSAPP_BASIC_AUTH=portal:$(hex 16)|" \
    .env
  echo "Created .env with fresh secrets. Edit PORTAL_DOMAIN and ACME_EMAIL, then add the"
  echo "TOTP secret to your authenticator: docker compose run --rm app python -m portal.cli totp-setup"
else
  echo ".env already has a TOTP secret; left untouched."
fi

# Free IP-to-ASN database (DB-IP Lite, CC BY 4.0, monthly). Re-run monthly (cron).
./scripts/update-asn-db.sh
