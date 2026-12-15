import io
import os
import re

import pytest
from conftest import csrf_of, login
from PIL import Image

from portal.services.uploads import UploadError, sniff, strip_jpeg

MP4 = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00" + b"\x00" * 5000
GP3 = b"\x00\x00\x00\x14ftyp3gp4\x00\x00\x00\x00" + b"\x00" * 5000
GPS_MARK = b"GPSTEST-3.1390N-101.6869E"


def jpeg(orientation=1, size=(40, 20)) -> bytes:
    im = Image.new("RGB", size, "red")
    exif = Image.Exif()
    exif[0x010F] = "Nokia"  # Make
    exif[0x0112] = orientation
    exif[0x010E] = GPS_MARK.decode()  # ImageDescription: easy-to-spot marker
    buf = io.BytesIO()
    im.save(buf, "JPEG", exif=exif.tobytes(), comment=b"secret comment")
    return buf.getvalue()


def upload(c, data, csrf=None, filename="x.jpg", csrf_first=True):
    csrf = csrf_of(c) if csrf is None else csrf
    boundary = "----nokiaBoundary"
    parts = [("csrf", None, csrf.encode()), ("file", filename, data)]
    if not csrf_first:
        parts.reverse()
    body = b""
    for name, fn, val in parts:
        disp = f'form-data; name="{name}"' + (f'; filename="{fn}"' if fn else "")
        body += f"--{boundary}\r\nContent-Disposition: {disp}\r\n".encode()
        if fn:
            body += b"Content-Type: application/octet-stream\r\n"
        body += b"\r\n" + val + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    return c.post("/upload", content=body, headers={"content-type": f"multipart/form-data; boundary={boundary}"})


def stored(c):
    root = c.app.state.settings.upload_dir
    return [p for p in root.rglob("*") if p.is_file()]


@pytest.fixture
def up(client_factory, fake_bins):
    return login(client_factory(**fake_bins))


def test_sniff_allowlist():
    assert sniff(jpeg())[0] == "jpg"
    assert sniff(MP4)[0] == "mp4"
    assert sniff(GP3)[0] == "3gp"
    for bad in (b"\x89PNG\r\n\x1a\n" + b"\x00" * 30, b"GIF89a" + b"\x00" * 30,
                b"\x00\x00\x00\x14ftypqt  " + b"\x00" * 30, b"<?php system($_GET[1]); ?>", b"\x7fELF\x02\x01\x01"):
        assert sniff(bad) is None


def test_strip_jpeg_lossless():
    src = jpeg()
    assert b"Exif" in src and GPS_MARK in src and b"secret comment" in src
    out = strip_jpeg(src)
    assert b"Exif" not in out and GPS_MARK not in out and b"secret comment" not in out
    assert src[src.index(b"\xff\xda"):] == out[out.index(b"\xff\xda"):]  # image data untouched
    Image.open(io.BytesIO(out)).load()
    with pytest.raises(UploadError):
        strip_jpeg(b"\xff\xd8\xff\xe1\x00\xff")  # truncated segment


def test_upload_jpeg_strips_exif(up):
    r = upload(up, jpeg(), filename="../../etc/passwd.php")
    assert r.status_code == 200, r.text
    [f] = stored(up)
    assert re.fullmatch(r"\d{4}-\d{2}", f.parent.name)
    assert re.fullmatch(r"[0-9a-f-]{36}\.jpg", f.name)
    data = f.read_bytes()
    assert b"Exif" not in data and GPS_MARK not in data and b"Nokia" not in data
    assert oct(os.stat(f).st_mode & 0o777) == "0o640"
    assert not list((up.app.state.settings.upload_dir / ".incoming").iterdir())  # no temp leftovers


def test_upload_rotated_jpeg_baked_in(up):
    assert upload(up, jpeg(orientation=6, size=(40, 20))).status_code == 200
    [f] = stored(up)
    with Image.open(f) as im:
        assert im.size == (20, 40)  # rotation applied to pixels
        assert not im.getexif()


def test_upload_video_remuxed(up):
    assert upload(up, GP3, filename="clip.3gp").status_code == 200
    assert stored(up)[0].suffix == ".3gp"


def test_reject_png_and_disguised(up):
    png = io.BytesIO()
    Image.new("RGB", (4, 4)).save(png, "PNG")
    assert upload(up, png.getvalue(), filename="a.jpg").status_code == 415
    assert upload(up, b"<?php echo 1; ?>" + b" " * 100).status_code == 415
    assert stored(up) == []


def test_reject_corrupt_jpeg(up):
    bad = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"\x00" * 3000  # magic ok, not decodable
    assert upload(up, bad).status_code == 422
    assert stored(up) == []


def test_reject_bad_csrf_or_order(up):
    assert upload(up, jpeg(), csrf="forged").status_code == 403
    assert upload(up, jpeg(), csrf="é").status_code == 403
    assert upload(up, jpeg(), csrf_first=False).status_code == 403
    assert stored(up) == []


def test_reject_too_large(client_factory, fake_bins):
    c = login(client_factory(upload_max_mb=1, **fake_bins))
    assert upload(c, jpeg() + b"\x00" * (2 * 1024 * 1024)).status_code == 413
    assert stored(c) == []


def test_reject_empty(up):
    assert upload(up, b"", filename="").status_code == 400
