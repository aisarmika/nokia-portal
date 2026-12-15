#!/bin/sh
set -eu
for v in ICECAST_SOURCE_PASSWORD ICECAST_ADMIN_PASSWORD; do
  eval "val=\${$v:-}"
  case "$val" in
    ""|*[!A-Za-z0-9]*) echo "$v must be set and alphanumeric (run scripts/setup.sh)" >&2; exit 1 ;;
  esac
done
sed -e "s|__SOURCE_PASSWORD__|$ICECAST_SOURCE_PASSWORD|" \
    -e "s|__ADMIN_PASSWORD__|$ICECAST_ADMIN_PASSWORD|" \
    /etc/icecast-portal/icecast.xml.tmpl > /tmp/icecast.xml
exec icecast2 -c /tmp/icecast.xml
