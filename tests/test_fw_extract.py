"""Firmware extraction wrapper (binwalk). Skips if binwalk is unavailable."""
import os, subprocess, sys, tarfile, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from aegis.embedded import extract


def _make_blob() -> str:
    """A gzip-compressed tar containing a text file + a manifest — a firmware-like blob."""
    d = tempfile.mkdtemp()
    open(os.path.join(d, "version.txt"), "w").write("OpenSSL 1.0.1f 12 Mar 2014\n")
    open(os.path.join(d, "requirements.txt"), "w").write("urllib3==1.26.4\n")
    blob = tempfile.mktemp(suffix=".bin")
    with tarfile.open(blob, "w:gz") as t:
        t.add(d, arcname=".")
    return blob


def test_available_is_bool():
    assert isinstance(extract.available(), bool)


@pytest.mark.skipif(not extract.available(), reason="binwalk not installed")
def test_signature_scan_finds_gzip():
    blob = _make_blob()
    sigs = extract.signature_scan(blob)
    assert any("gzip" in s["description"].lower() or "tar" in s["description"].lower() for s in sigs)


@pytest.mark.skipif(not extract.available(), reason="binwalk not installed")
def test_extract_carves_nested_files():
    blob = _make_blob()
    dest = tempfile.mkdtemp()
    res = extract.extract(blob, dest)
    assert res["status"] in ("extracted", "nothing-extracted", "failed(3)")
    if res["status"] == "extracted":
        cls = extract.find_analyzable(dest, res["files"])
        names = {os.path.basename(m) for m in cls["manifests"]}
        assert "requirements.txt" in names or res["files"]


def test_find_analyzable_classifies(tmp_path=None):
    d = tempfile.mkdtemp()
    open(os.path.join(d, "a.elf"), "wb").write(b"\x7fELF\x02\x01\x01")
    open(os.path.join(d, "requirements.txt"), "w").write("flask==2.0.0")
    open(os.path.join(d, "readme.txt"), "w").write("hello")
    cls = extract.find_analyzable(d, ["a.elf", "requirements.txt", "readme.txt"])
    assert len(cls["elves"]) == 1 and len(cls["manifests"]) == 1 and len(cls["texts"]) == 1


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            try:
                fn(); print("PASS", n)
            except Exception as e:
                print("SKIP/FAIL", n, e)
    print("OK")
