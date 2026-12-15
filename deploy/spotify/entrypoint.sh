#!/bin/sh
# Usage:  (default)  stream to Icecast forever
#         login      one-time interactive OAuth; credentials cached in /data
set -eu
NAME="${SPOTIFY_DEVICE_NAME:-Nokia Portal}"

if [ "${1:-}" = "login" ]; then
  echo "Open the URL below on a computer, approve, then paste the URL you land on"
  echo "(http://127.0.0.1:5588/login?code=...; the page itself will not load). Ctrl-C once it says 'Authenticated'."
  # shellcheck disable=SC2086
  exec librespot --name "$NAME" --system-cache /data --disable-discovery \
       --enable-oauth --oauth-port 0 --backend pipe --device /dev/null
fi

if [ ! -s /data/credentials.json ]; then
  echo "No Spotify credentials yet. Run:" >&2
  echo "  docker compose --profile spotify run --rm -it spotify login" >&2
  exec sleep infinity
fi

: "${ICECAST_SOURCE_PASSWORD:?}"
while true; do
  librespot --name "$NAME" --system-cache /data --cache /data/audio --cache-size-limit 200M \
      --disable-discovery --backend pipe --format S16 --bitrate 160 \
      --initial-volume 100 --device-type speaker \
    | ffmpeg -hide_banner -loglevel warning -f s16le -ar 44100 -ac 2 -i pipe:0 \
      -c:a libmp3lame -b:a "${SPOTIFY_STREAM_KBPS:-96}k" -content_type audio/mpeg \
      -ice_name "Nokia Portal" -f mp3 "icecast://source:${ICECAST_SOURCE_PASSWORD}@icecast:8000/spotify.mp3" \
    || true
  echo "spotify pipeline exited; restarting in 5s" >&2
  sleep 5
done
