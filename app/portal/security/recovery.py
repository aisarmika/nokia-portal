"""One-time backup codes, for when the authenticator phone isn't at hand.

10 codes of 10 digits (keypad friendly). Only salted SHA-256 hashes are stored;
each code is deleted when used. The same 3-strikes lockout as TOTP applies, so
online guessing of a 10-digit code is hopeless. Regenerate with the CLI
(`recovery-codes`), which invalidates the previous set.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
from pathlib import Path

log = logging.getLogger("portal.security")

DIGITS = 10


def normalize(code: str) -> str:
    """Accept '12345 67890' or '12345-67890' as typed; keep digits only."""
    return "".join(ch for ch in code if ch.isdigit())


class RecoveryCodes:
    def __init__(self, path: Path):
        self.path = path

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text())
            if isinstance(data, dict) and isinstance(data.get("hashes"), list):
                return data
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            log.error("backup codes file %s unreadable: backup codes disabled", self.path)
        return {"salt": "", "hashes": []}

    def _save(self, data: dict) -> None:
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.replace(tmp, self.path)

    @staticmethod
    def _hash(salt: str, code: str) -> str:
        return hashlib.sha256(f"{salt}:{code}".encode()).hexdigest()

    def generate(self, n: int = 10) -> list[str]:
        salt = secrets.token_hex(16)
        codes = ["".join(secrets.choice("0123456789") for _ in range(DIGITS)) for _ in range(n)]
        self._save({"salt": salt, "hashes": [self._hash(salt, c) for c in codes]})
        return codes

    def remaining(self) -> int:
        return len(self._load()["hashes"])

    def use(self, code: str) -> int | None:
        """Consume a code. Returns how many are left, or None if it's not valid."""
        code = normalize(code)
        if len(code) != DIGITS:
            return None
        data = self._load()
        h = self._hash(data["salt"], code)
        match = None
        for stored in data["hashes"]:
            if secrets.compare_digest(stored, h):  # check all, constant time per entry
                match = stored
        if match is None:
            return None
        data["hashes"].remove(match)
        self._save(data)
        return len(data["hashes"])
