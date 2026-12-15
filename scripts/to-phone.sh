#!/usr/bin/env bash
# Copy files from your PC to the Pi so the Nokia can download them
# (portal: Files to phone). Usage: scripts/to-phone.sh song.mp3 more/*.mp3
# Set PI=user@host if your Pi isn't mika@192.168.10.53.
set -euo pipefail
PI=${PI:-mika@192.168.10.53}
DEST=${DEST:-nokia-portal/data/to-phone/}
[ $# -gt 0 ] || { echo "usage: $0 FILE..." >&2; exit 1; }
for f in "$@"; do
  [ -f "$f" ] || { echo "not a file: $f" >&2; exit 1; }
  name=$(basename "$f")
  # Copy under a .part name, then rename: the portal never lists half-copied files.
  scp -q -- "$f" "$PI:$DEST.$name.part"
  part=$(printf %q "$DEST.$name.part"); final=$(printf %q "$DEST$name")
  ssh "$PI" "chmod 640 -- $part && mv -f -- $part $final"
  echo "sent: $name"
done
