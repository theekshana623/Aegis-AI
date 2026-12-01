"""Upload validation + archive-extraction safety (zip-bomb, path traversal, symlinks)."""
import io, os, sys, tarfile, tempfile, zipfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from aegis.server import uploads


def test_extension_allowlist():
    assert uploads.validate_filename("fw.bin") == ".bin"
    assert uploads.validate_filename("src.tar.gz") == ".tar.gz"
    with pytest.raises(uploads.UploadError):
        uploads.validate_filename("evil.exe")


def test_save_stream_hashes_and_caps():
    data = b"hello firmware"
    dest = tempfile.mktemp(suffix=".bin")
    size, sha = uploads.save_stream(io.BytesIO(data), dest)
    assert size == len(data) and len(sha) == 64
    # size cap
    uploads.MAX_UPLOAD_BYTES  # sanity
    big = io.BytesIO(b"A" * (1024))
    orig = uploads.MAX_UPLOAD_BYTES
    uploads.MAX_UPLOAD_BYTES = 100
    try:
        with pytest.raises(uploads.UploadError):
            uploads.save_stream(big, tempfile.mktemp())
    finally:
        uploads.MAX_UPLOAD_BYTES = orig


def test_zip_path_traversal_rejected():
    p = tempfile.mktemp(suffix=".zip")
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("../escape.txt", "x")
    with pytest.raises(uploads.UploadError):
        uploads.extract_archive(p, tempfile.mkdtemp())


def test_zip_absolute_path_rejected():
    p = tempfile.mktemp(suffix=".zip")
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("/etc/evil", "x")
    with pytest.raises(uploads.UploadError):
        uploads.extract_archive(p, tempfile.mkdtemp())


def test_zip_bomb_ratio_rejected():
    p = tempfile.mktemp(suffix=".zip")
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("bomb", b"\x00" * (20 * 1024 * 1024))  # compresses tiny, expands huge
    with pytest.raises(uploads.UploadError):
        uploads.extract_archive(p, tempfile.mkdtemp())


def test_tar_symlink_rejected():
    p = tempfile.mktemp(suffix=".tar")
    with tarfile.open(p, "w") as t:
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        t.addfile(info)
    with pytest.raises(uploads.UploadError):
        uploads.extract_archive(p, tempfile.mkdtemp())


def test_safe_zip_extracts():
    p = tempfile.mktemp(suffix=".zip")
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("src/a.c", "int main(){return 0;}")
        z.writestr("src/b.h", "#define X 1")
    dest = tempfile.mkdtemp()
    files = uploads.extract_archive(p, dest)
    assert len(files) == 2
    assert os.path.exists(os.path.join(dest, "src", "a.c"))


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
