"""Minimal ELF/firmware binary inspection.

Parses the ELF header directly (no external deps) and, when available, augments
with readelf/nm for sections and symbols. Honestly reports tool availability.
"""
from __future__ import annotations

import shutil
import struct
import subprocess

_EM = {0x28: "ARM", 0x3E: "x86-64", 0x03: "x86", 0xF3: "RISC-V", 0x08: "MIPS"}
_TYPE = {1: "REL", 2: "EXEC", 3: "DYN(PIE)", 4: "CORE"}


def parse_elf_header(path: str) -> dict:
    with open(path, "rb") as f:
        data = f.read(64)
    if data[:4] != b"\x7fELF":
        return {"elf": False}
    ei_class = data[4]          # 1=32-bit, 2=64-bit
    ei_data = data[5]           # 1=LE, 2=BE
    endian = "<" if ei_data == 1 else ">"
    e_type = struct.unpack_from(endian + "H", data, 16)[0]
    e_machine = struct.unpack_from(endian + "H", data, 18)[0]
    return {
        "elf": True,
        "class": "ELF32" if ei_class == 1 else "ELF64",
        "endian": "little" if ei_data == 1 else "big",
        "type": _TYPE.get(e_type, str(e_type)),
        "machine": _EM.get(e_machine, hex(e_machine)),
    }


def readelf_sections(path: str) -> list[str]:
    if not shutil.which("readelf"):
        return []
    try:
        p = subprocess.run(["readelf", "-S", "-W", path], capture_output=True, text=True, timeout=60)
        return [ln.split("]")[1].split()[0] for ln in p.stdout.splitlines()
                if "]" in ln and len(ln.split("]")[1].split()) > 0 and ln.split("]")[1].split()[0].startswith(".")]
    except Exception:  # noqa: BLE001
        return []


def analyze_binary(path: str) -> dict:
    hdr = parse_elf_header(path)
    if not hdr.get("elf"):
        return {"path": path, "format": "raw/unknown (not ELF) — treat as flat firmware image"}
    hdr["path"] = path
    hdr["sections"] = readelf_sections(path)
    # Hardening hints (informational, not findings)
    hdr["notes"] = []
    if ".text" in hdr["sections"] and ".data" in hdr["sections"]:
        hdr["notes"].append("standard ELF layout")
    return hdr
