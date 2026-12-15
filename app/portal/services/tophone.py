"""Files to phone: anything you copy into data/to-phone on the Pi can be
downloaded on the Nokia (MP3s into Audio on the SD card, etc.).

Only regular files directly in that folder are offered: no symlinks, no
subfolders, no dotfiles or partial copies. Downloads are always attachments,
and only media/PDF/text keep their real type, so a stray HTML or SVG file can
never run as a page on the portal's origin.
"""

from __future__ import annotations

import mimetypes
import os
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path

PARTIAL = (".part", ".tmp", ".crdownload", ".filepart")
KEEP_TYPES = ("audio/", "video/", "image/jpeg", "image/png", "image/gif", "application/pdf", "text/plain")
MIME_EXTRA = {".amr": "audio/amr", ".3gp": "video/3gpp", ".m4a": "audio/mp4", ".aac": "audio/aac", ".opus": "audio/ogg"}


@dataclass
class FileInfo:
    name: str
    size: int
    mtime: float


def valid_name(name: str) -> bool:
    return (
        0 < len(name) <= 200
        and "/" not in name and "\\" not in name and "\x00" not in name
        and not name.startswith(".")
        and not name.endswith(PARTIAL)
        and name.isprintable()
    )


def media_type(name: str) -> str:
    ext = os.path.splitext(name)[1].lower()
    t = MIME_EXTRA.get(ext) or mimetypes.guess_type(name)[0] or ""
    return t if t.startswith(KEEP_TYPES) else "application/octet-stream"


class ToPhone:
    def __init__(self, root: Path):
        self.root = root

    def prepare(self) -> None:
        if not self.root.is_dir():
            self.root.mkdir(parents=True, exist_ok=True)
            try:  # group-writable + setgid, so your Pi login (same group) can copy files in
                self.root.chmod(0o2770)
            except OSError:
                pass

    def list(self) -> list[FileInfo]:
        out = []
        try:
            with os.scandir(self.root) as it:
                for e in it:
                    if valid_name(e.name) and e.is_file(follow_symlinks=False):
                        st = e.stat(follow_symlinks=False)
                        out.append(FileInfo(e.name, st.st_size, st.st_mtime))
        except OSError:
            return []
        out.sort(key=lambda f: f.mtime, reverse=True)
        return out

    def get(self, name: str) -> Path | None:
        if not valid_name(name):
            return None
        p = self.root / name
        try:
            st = os.lstat(p)
        except OSError:
            return None
        return p if stat.S_ISREG(st.st_mode) else None

    def info(self, name: str) -> FileInfo | None:
        p = self.get(name)
        if p is None:
            return None
        st = os.lstat(p)
        return FileInfo(name, st.st_size, st.st_mtime)

    def delete(self, name: str) -> bool:
        p = self.get(name)
        if p is None:
            return False
        try:
            p.unlink()
            return True
        except OSError:
            return False

    def free_bytes(self) -> int:
        try:
            return shutil.disk_usage(self.root).free
        except OSError:
            return 0
