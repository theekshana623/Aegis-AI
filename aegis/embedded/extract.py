"""Firmware extraction & component inventory via binwalk.

Honest about limits: binwalk may find nothing, extract only partially, or fail on
encrypted/proprietary images. We report what actually happened and never claim an
extraction that did not occur. Nothing here executes extracted content.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess


def available() -> bool:
    return shutil.which("binwalk") is not None


def _run(cmd: list[str], timeout: int = 180, cwd: str | None = None):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")


def signature_scan(path: str) -> list[dict]:
    """`binwalk -B` signature inventory. Returns [{offset, description}]."""
    if not available():
        return []
    p = _run(["binwalk", "-B", path], timeout=120)
    if not p or p.returncode not in (0, None):
        return []
    out = []
    for line in p.stdout.splitlines():
        m = re.match(r"^\s*(\d+)\s+0x[0-9A-Fa-f]+\s+(.+)$", line)
        if m:
            out.append({"offset": int(m.group(1)), "description": m.group(2).strip()})
    return out


def extract(path: str, dest_dir: str, timeout: int = 240) -> dict:
    """Attempt `binwalk -e` into dest_dir. Returns a status dict with extracted files.
    Reports partial/failed extraction honestly."""
    if not available():
        return {"status": "unavailable", "files": [], "note": "binwalk not installed"}
    os.makedirs(dest_dir, exist_ok=True)
    # -M recurses into nested archives (matryoshka); -e extracts; -C sets carve dir.
    p = _run(["binwalk", "-Me", "-C", dest_dir, path], timeout=timeout)
    if p is None:
        return {"status": "unavailable", "files": [], "note": "binwalk not runnable"}
    files = []
    for dp, _, names in os.walk(dest_dir):
        for n in names:
            fp = os.path.join(dp, n)
            try:
                if os.path.getsize(fp) > 0:
                    files.append(os.path.relpath(fp, dest_dir))
            except OSError:
                pass
    status = "extracted" if files else ("nothing-extracted" if p.returncode in (0, None)
                                        else f"failed({p.returncode})")
    note = ""
    if not files:
        note = ("No embedded filesystem/content was carved — the image may be a flat/raw blob, "
                "encrypted, or use an unsupported format.")
    return {"status": status, "files": files[:2000], "note": note,
            "stderr": (p.stderr or "")[:500]}


def find_analyzable(dest_dir: str, files: list[str]) -> dict:
    """Classify extracted files into ELF binaries / source / manifests / text."""
    elves, sources, manifests, texts = [], [], [], []
    MANIFEST_NAMES = ("requirements.txt", "package-lock.json", "package.json", "go.mod",
                      "cargo.lock", "gemfile.lock", "composer.lock", "pom.xml")
    for rel in files:
        fp = os.path.join(dest_dir, rel)
        low = rel.lower()
        try:
            with open(fp, "rb") as f:
                head = f.read(4)
        except OSError:
            continue
        if head == b"\x7fELF":
            elves.append(fp)
        elif low.endswith((".c", ".h", ".cpp", ".cc")):
            sources.append(fp)
        elif os.path.basename(low) in MANIFEST_NAMES:
            manifests.append(fp)
        elif low.endswith((".txt", ".conf", ".cfg", ".ini", ".sh", ".json")):
            texts.append(fp)
    return {"elves": elves[:50], "sources": sources[:200],
            "manifests": manifests[:50], "texts": texts[:200]}
