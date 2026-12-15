"""RFC 6238 TOTP (SHA-1, 6 digits, 30 s): Google Authenticator, Bitwarden, Aegis.

Replay protection: a code is accepted at most once. The last accepted time
step is persisted, so a code Opera's proxy saw in a login form can't be reused
afterwards, even across restarts.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import struct
import time
from pathlib import Path
from urllib.parse import quote

DIGITS = 6
PERIOD = 30
CODE = re.compile(r"^[0-9]{6}$")


def _key(secret_b32: str) -> bytes:
    s = secret_b32.replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(key: bytes, counter: int) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    n = struct.unpack(">I", mac[off : off + 4])[0] & 0x7FFFFFFF
    return str(n % 10**DIGITS).zfill(DIGITS)


def provisioning_uri(secret_b32: str, account: str = "nokia", issuer: str = "Pi Portal") -> str:
    return (
        f"otpauth://totp/{quote(issuer)}:{quote(account)}?secret={secret_b32}"
        f"&issuer={quote(issuer)}&algorithm=SHA1&digits={DIGITS}&period={PERIOD}"
    )


class TOTP:
    def __init__(self, secret_b32: str, state_file: Path, window: int = 1):
        self.key = _key(secret_b32)
        self.state_file = state_file
        self.window = window
        self.clock = time.time
        self.last_counter = self._load()

    def _load(self) -> int:
        try:
            return int(self.state_file.read_text().strip())
        except (OSError, ValueError):
            return -1

    def _save(self) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(str(self.last_counter))
        tmp.replace(self.state_file)

    def now(self) -> str:
        return hotp(self.key, int(self.clock() // PERIOD))

    def verify(self, code: str) -> bool:
        code = (code or "").strip().replace(" ", "")
        if not CODE.match(code):
            return False
        c0 = int(self.clock() // PERIOD)
        matched = None
        for c in range(c0 - self.window, c0 + self.window + 1):
            if hmac.compare_digest(hotp(self.key, c), code):
                matched = c
        if matched is None or matched <= self.last_counter:
            return False  # wrong, or already used (replay)
        self.last_counter = matched
        self._save()
        return True
