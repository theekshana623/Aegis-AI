"""Safe handling of uploaded firmware / source archives.

Guarantees:
  * extension allowlist + size cap
  * SHA-256 of the stored bytes
  * archive extraction that refuses path traversal, absolute paths, symlinks,
    too many entries, oversized members and high compression ratios (zip bombs)
  * uploaded files are stored in a per-job directory and are NEVER executed
"""
from __future__ import annotations

import hashlib
import os
import tarfile
import zipfile

# Firmware blobs + images + archives + source archives.
FIRMWARE_EXT = {".bin", ".hex", ".elf", ".fw", ".img", ".rom"}
ARCHIVE_EXT = {".zip", ".tar", ".tar.gz", ".tgz", ".gz"}
SOURCE_ARCHIVE_EXT = {".zip", ".tar", ".tar.gz", ".tgz"}
ALLOWED_EXT = FIRMWARE_EXT | ARCHIVE_EXT

MAX_UPLOAD_BYTES = 100 * 1024 * 1024        # 100 MB stored upload cap
MAX_EXTRACT_BYTES = 400 * 1024 * 1024       # 400 MB total uncompressed cap
MAX_EXTRACT_FILES = 20_000                  # member count cap
MAX_MEMBER_BYTES = 80 * 1024 * 1024         # per-member uncompressed cap
MAX_RATIO = 200                             # uncompressed/compressed ratio cap


class UploadError(ValueError):
    pass


def ext_of(filename: str) -> str:
    name = filename.lower()
    for comp in (".tar.gz",):
        if name.endswith(comp):
            return comp
    _, dot, rest = name.rpartition(".")
    return "." + rest if dot else ""


def validate_filename(filename: str) -> str:
    ext = ext_of(filename)
    if ext not in ALLOWED_EXT:
        raise UploadError(f"unsupported file type '{ext or '(none)'}'. "
                          f"Allowed: {', '.join(sorted(ALLOWED_EXT))}")
    return ext


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def save_stream(fileobj, dest_path: str) -> tuple[int, str]:
    """Stream an uploaded file to disk with a hard size cap. Returns (size, sha256)."""
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    total = 0
    h = hashlib.sha256()
    with open(dest_path, "wb") as out:
        while True:
            chunk = fileobj.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_UPLOAD_BYTES:
                out.close()
                os.remove(dest_path)
                raise UploadError(f"upload exceeds {MAX_UPLOAD_BYTES // (1024*1024)} MB cap")
            h.update(chunk)
            out.write(chunk)
    return total, h.hexdigest()


def _safe_join(base: str, *parts: str) -> str:
    target = os.path.realpath(os.path.join(base, *parts))
    base_real = os.path.realpath(base)
    if target != base_real and not target.startswith(base_real + os.sep):
        raise UploadError(f"path traversal blocked: {parts!r}")
    return target


def extract_archive(archive_path: str, dest_dir: str) -> list[str]:
    """Safely extract a zip/tar(.gz). Returns the list of extracted relative paths.
    Raises UploadError on any traversal / symlink / zip-bomb condition."""
    os.makedirs(dest_dir, exist_ok=True)
    ext = ext_of(archive_path)
    if ext == ".zip":
        return _extract_zip(archive_path, dest_dir)
    if ext in (".tar", ".tar.gz", ".tgz", ".gz"):
        return _extract_tar(archive_path, dest_dir)
    raise UploadError(f"not an extractable archive: {ext}")


def _guard_totals(total_bytes: int, count: int) -> None:
    if total_bytes > MAX_EXTRACT_BYTES:
        raise UploadError("archive expands beyond the uncompressed size cap (zip bomb?)")
    if count > MAX_EXTRACT_FILES:
        raise UploadError("archive has too many members (zip bomb?)")


def _extract_zip(path: str, dest: str) -> list[str]:
    out: list[str] = []
    total = 0
    with zipfile.ZipFile(path) as z:
        comp = sum(i.compress_size for i in z.infolist()) or 1
        uncomp = sum(i.file_size for i in z.infolist())
        if uncomp / comp > MAX_RATIO and uncomp > 10 * 1024 * 1024:
            raise UploadError(f"compression ratio {uncomp // comp}x exceeds cap (zip bomb?)")
        for info in z.infolist():
            name = info.filename
            if name.endswith("/"):
                continue
            if os.path.isabs(name) or ".." in name.split("/"):
                raise UploadError(f"unsafe archive member: {name!r}")
            if info.file_size > MAX_MEMBER_BYTES:
                raise UploadError(f"archive member too large: {name!r}")
            total += info.file_size
            _guard_totals(total, len(out) + 1)
            target = _safe_join(dest, name)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(info) as src, open(target, "wb") as dst:
                dst.write(src.read())
            out.append(os.path.relpath(target, dest))
    return out


def _extract_tar(path: str, dest: str) -> list[str]:
    out: list[str] = []
    total = 0
    with tarfile.open(path) as t:
        for member in t.getmembers():
            if member.isdir():
                continue
            if member.issym() or member.islnk() or member.isdev():
                raise UploadError(f"unsafe archive member (link/device): {member.name!r}")
            name = member.name
            if os.path.isabs(name) or ".." in name.split("/"):
                raise UploadError(f"unsafe archive member: {name!r}")
            if member.size > MAX_MEMBER_BYTES:
                raise UploadError(f"archive member too large: {name!r}")
            total += member.size
            _guard_totals(total, len(out) + 1)
            target = _safe_join(dest, name)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            src = t.extractfile(member)
            if src is None:
                continue
            with open(target, "wb") as dst:
                dst.write(src.read())
            out.append(os.path.relpath(target, dest))
    return out
