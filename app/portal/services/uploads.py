"""Streaming, validated media upload straight to disk.

- The multipart body is parsed incrementally; nothing is buffered in RAM/tmpfs.
- The CSRF field must come *before* the file part, so forged uploads are
  rejected before a single byte of file data is written.
- File type is decided by magic bytes only (client name/MIME is ignored), and
  checked on the first bytes, so a wrong type is refused without reading 25 MB.
  Allowed: JPEG, MP4, 3GP.
- Metadata is stripped before storing: JPEG APPn/COM segments (EXIF incl. GPS,
  XMP, IPTC, comments) are removed losslessly, or the image is re-encoded once
  if it needs rotating; videos are remuxed by ffmpeg without metadata. A file
  that fails to parse is rejected, which doubles as a structural check.
- Stored as uploads/YYYY-MM/<uuid4>.<ext>, mode 0640, outside any web root and
  never served back by the portal.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable

from starlette.concurrency import run_in_threadpool

from python_multipart.multipart import MultipartParser, parse_options_header

SNIFF_BYTES = 32
MAX_TEXT_FIELD = 256
MP4_BRANDS = {
    b"isom", b"iso2", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"avc1",
    b"M4V ", b"M4VH", b"M4VP", b"MSNV", b"dash", b"f4v ",
}


def sniff(head: bytes) -> tuple[str, str] | None:
    """Return (extension, mime) from magic bytes, or None if not allowed."""
    if head.startswith(b"\xff\xd8\xff"):
        return "jpg", "image/jpeg"
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand.startswith((b"3gp", b"3ge", b"3gg")):
            return "3gp", "video/3gpp"
        if brand in MP4_BRANDS:
            return "mp4", "video/mp4"
    return None


# JPEG segments kept: APP0 (JFIF), APP2 (ICC colour profile), APP14 (Adobe
# colour transform). Dropped: APP1 (EXIF/GPS/XMP), APP13 (IPTC), all other
# APPn, and COM (comments).
_KEEP_APP = {0xE0, 0xE2, 0xEE}


def strip_jpeg(data: bytes) -> bytes:
    """Lossless metadata strip: copy every segment except APPn/COM, then the
    entropy-coded image data untouched."""
    if data[:2] != b"\xff\xd8":
        raise UploadError(415, "Not a JPEG")
    out = bytearray(b"\xff\xd8")
    i, n = 2, len(data)
    while i < n:
        if data[i] != 0xFF:
            raise UploadError(422, "Damaged JPEG")
        while i < n and data[i] == 0xFF:  # fill bytes
            i += 1
        if i >= n:
            break
        marker = data[i]
        i += 1
        if marker == 0xDA:  # start of scan: rest is image data
            out += b"\xff\xda" + data[i:]
            return bytes(out)
        if marker == 0xD9:
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            out += bytes((0xFF, marker))
            continue
        if i + 2 > n:
            break
        seglen = int.from_bytes(data[i : i + 2], "big")
        if seglen < 2 or i + seglen > n:
            raise UploadError(422, "Damaged JPEG")
        seg = data[i : i + seglen]
        i += seglen
        if marker == 0xFE or (0xE0 <= marker <= 0xEF and marker not in _KEEP_APP):
            continue
        out += bytes((0xFF, marker)) + seg
    raise UploadError(422, "Damaged JPEG (no image data)")


def clean_jpeg(src: Path, dst: Path) -> None:
    from PIL import Image, ImageOps, UnidentifiedImageError

    Image.MAX_IMAGE_PIXELS = 40_000_000  # decompression-bomb guard (Nokia: ~2 MP)
    try:
        with Image.open(src) as im:
            if im.format != "JPEG":
                raise UploadError(415, "Not a JPEG")
            orientation = im.getexif().get(0x0112, 1)
            im.verify()
        if orientation in (2, 3, 4, 5, 6, 7, 8):
            # Rotation lives in EXIF, which we drop: bake it into the pixels.
            with Image.open(src) as im:
                rotated = ImageOps.exif_transpose(im)
                icc = im.info.get("icc_profile")
                rotated.save(dst, "JPEG", quality=92, icc_profile=icc)  # no exif/xmp passed
        else:
            dst.write_bytes(strip_jpeg(src.read_bytes()))
        with Image.open(dst) as im:
            im.load()  # the cleaned file must still decode
    except UploadError:
        raise
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError, SyntaxError) as e:
        raise UploadError(422, "Damaged or oversized JPEG") from e


async def clean_video(ffmpeg: str, src: Path, dst: Path, ext: str) -> None:
    """Remux (no re-encode) keeping only audio/video streams, dropping all
    container metadata (GPS, device, dates), chapters and data tracks."""
    cmd = [
        ffmpeg, "-hide_banner", "-loglevel", "error", "-nostdin", "-i", str(src),
        "-map", "0:v?", "-map", "0:a?", "-c", "copy",
        "-map_metadata", "-1", "-map_chapters", "-1", "-fflags", "+bitexact",
        *(["-movflags", "+faststart"] if ext == "mp4" else []),
        "-f", "3gp" if ext == "3gp" else "mp4", "-y", str(dst),
    ]
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE
    )
    try:
        _, err = await asyncio.wait_for(proc.communicate(), 180)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise UploadError(422, "Video took too long to process")
    if proc.returncode != 0 or not dst.is_file() or dst.stat().st_size == 0:
        raise UploadError(422, "Could not process this video")


class UploadError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status = status
        self.msg = msg


@dataclass
class Received:
    tmp: Path
    ext: str
    mime: str
    size: int


@dataclass
class Stored:
    rel: str
    ext: str
    mime: str
    size: int


class UploadReceiver:
    """Feed it raw body chunks; call finish() at the end."""

    def __init__(self, boundary: bytes, root: Path, csrf_ok: Callable[[str], bool]):
        self.root = root
        self.csrf_ok = csrf_ok
        self.csrf_verified = False
        self.incoming = root / ".incoming"
        self.incoming.mkdir(parents=True, exist_ok=True)
        self._hname = bytearray()
        self._hval = bytearray()
        self._headers: dict[bytes, bytes] = {}
        self._part: str | None = None  # "csrf" | "file" | "skip"
        self._text = bytearray()
        self._head = bytearray()
        self._fd: int | None = None
        self._tmp: Path | None = None
        self._kind: tuple[str, str] | None = None
        self._size = 0
        self._files_seen = 0
        self.parser = MultipartParser(
            boundary,
            {
                "on_part_begin": self._part_begin,
                "on_header_field": lambda d, s, e: self._hname.extend(d[s:e]),
                "on_header_value": lambda d, s, e: self._hval.extend(d[s:e]),
                "on_header_end": self._header_end,
                "on_headers_finished": self._headers_done,
                "on_part_data": self._data,
                "on_part_end": self._part_end,
            },
        )

    # ---- parser callbacks -------------------------------------------------------
    def _part_begin(self):
        self._headers.clear()
        self._part = None
        self._text.clear()

    def _header_end(self):
        self._headers[bytes(self._hname).lower()] = bytes(self._hval)
        self._hname.clear()
        self._hval.clear()

    def _headers_done(self):
        _, opts = parse_options_header(self._headers.get(b"content-disposition", b""))
        name = opts.get(b"name", b"")
        if name == b"csrf":
            self._part = "csrf"
        elif name == b"file" and b"filename" in opts:
            if not self.csrf_verified:
                raise UploadError(403, "Form expired, reload the page")
            self._files_seen += 1
            if self._files_seen > 1:
                raise UploadError(400, "One file at a time")
            self._part = "file"
            self._head.clear()
        else:
            self._part = "skip"

    def _data(self, data: bytes, start: int, end: int):
        chunk = data[start:end]
        if self._part == "csrf":
            self._text.extend(chunk)
            if len(self._text) > MAX_TEXT_FIELD:
                raise UploadError(400, "Bad form")
        elif self._part == "file":
            if self._fd is None:
                self._head.extend(chunk)
                if len(self._head) >= SNIFF_BYTES:
                    self._open_file()
            else:
                self._write(chunk)

    def _part_end(self):
        if self._part == "csrf":
            self.csrf_verified = self.csrf_ok(self._text.decode("ascii", "replace"))
        elif self._part == "file" and self._fd is None:
            if not self._head:
                raise UploadError(400, "No file selected")
            self._open_file()  # tiny file: sniff what we have
        self._part = None

    # ---- file handling -----------------------------------------------------------
    def _open_file(self):
        self._kind = sniff(bytes(self._head[:SNIFF_BYTES]))
        if self._kind is None:
            raise UploadError(415, "Only JPEG photos and MP4/3GP videos")
        self._tmp = self.incoming / f"{uuid.uuid4().hex}.part"
        self._fd = os.open(self._tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        head = bytes(self._head)
        self._head.clear()
        self._write(head)

    def _write(self, b: bytes):
        mv = memoryview(b)
        while mv:
            n = os.write(self._fd, mv)
            mv = mv[n:]
        self._size += len(b)

    # ---- public API ------------------------------------------------------------------
    def feed(self, chunk: bytes) -> None:
        self.parser.write(chunk)

    def finish(self) -> Received:
        self.parser.finalize()
        if self._fd is None or self._kind is None or self._tmp is None:
            raise UploadError(400, "No file selected")
        os.fsync(self._fd)
        os.close(self._fd)
        self._fd = None
        ext, mime = self._kind
        rec = Received(self._tmp, ext, mime, self._size)
        self._tmp = None  # ownership passes to UploadStore.store()
        return rec

    def abort(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        if self._tmp is not None:
            self._tmp.unlink(missing_ok=True)
            self._tmp = None


class UploadStore:
    def __init__(self, root: Path, min_free_mb: int, ffmpeg_bin: str = "ffmpeg"):
        self.root = root
        self.min_free = min_free_mb * 1024 * 1024
        self.ffmpeg = ffmpeg_bin

    async def store(self, rec: Received) -> Stored:
        """Strip metadata, then move into uploads/YYYY-MM/<uuid4>.<ext> (0640)."""
        clean = rec.tmp.with_name(rec.tmp.stem + ".clean")
        try:
            if rec.ext == "jpg":
                await run_in_threadpool(clean_jpeg, rec.tmp, clean)
            else:
                await clean_video(self.ffmpeg, rec.tmp, clean, rec.ext)
            month = datetime.now().strftime("%Y-%m")
            dest_dir = self.root / month
            dest_dir.mkdir(mode=0o750, exist_ok=True)
            dest = dest_dir / f"{uuid.uuid4()}.{rec.ext}"
            os.replace(clean, dest)
            os.chmod(dest, 0o640)
            return Stored(f"{month}/{dest.name}", rec.ext, rec.mime, dest.stat().st_size)
        finally:
            rec.tmp.unlink(missing_ok=True)
            clean.unlink(missing_ok=True)

    def prepare(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        inc = self.root / ".incoming"
        if inc.is_dir():
            for p in inc.iterdir():
                p.unlink(missing_ok=True)

    def has_room(self, incoming: int) -> bool:
        self.root.mkdir(parents=True, exist_ok=True)
        return shutil.disk_usage(self.root).free - incoming > self.min_free

    def recent(self, n: int = 5) -> list[Stored]:
        out: list[tuple[float, Stored]] = []
        if not self.root.is_dir():
            return []
        months = sorted((d for d in self.root.iterdir() if d.is_dir() and d.name[:1].isdigit()), reverse=True)
        for d in months[:2]:
            for f in d.iterdir():
                st = f.stat()
                out.append((st.st_mtime, Stored(f"{d.name}/{f.name}", f.suffix[1:], "", st.st_size)))
        return [s for _, s in sorted(out, key=lambda x: x[0], reverse=True)[:n]]
