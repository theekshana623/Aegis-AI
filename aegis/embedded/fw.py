"""Firmware/binary identification and surface analysis using standard CLI tools.

Uses only tools that are present and reports honestly when one is missing or a step
yields nothing. These produce POTENTIAL signals / evidence — never CONFIRMED findings.
Nothing here executes the uploaded file.
"""
from __future__ import annotations

import re
import shutil
import subprocess

# Imported/linked functions that are classic memory-safety footguns.
DANGEROUS_IMPORTS = {
    "strcpy": "CWE-120", "strcat": "CWE-120", "sprintf": "CWE-120", "vsprintf": "CWE-120",
    "gets": "CWE-242", "scanf": "CWE-120", "memcpy": "CWE-120", "system": "CWE-78",
    "popen": "CWE-78", "exec": "CWE-78", "strtok": "CWE-120", "alloca": "CWE-770",
}

# Secret/credential heuristics against extracted strings (reported as POTENTIAL).
_SECRET_PATTERNS = [
    ("CWE-798", "AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("CWE-798", "private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("CWE-798", "generic api key/token assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|passwd|password)\b\s*[:=]\s*['\"][^'\"]{6,}['\"]")),
    ("CWE-259", "hardcoded root password entry", re.compile(r"\broot:[^:\s]{1,}:0:0:")),
    ("CWE-798", "slack/bot token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("CWE-798", "JWT-looking token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.")),
]


def _run(cmd: list[str], timeout: int = 60) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"{cmd[0]} not installed"
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]} timed out"


def identify(path: str) -> dict:
    """`file(1)` type/arch identification. Honest about tool absence."""
    if not shutil.which("file"):
        return {"available": False, "description": "`file` not installed"}
    rc, out, err = _run(["file", "-b", path])
    desc = out.strip() if rc == 0 else (err.strip() or "unknown")
    arch = None
    for a in ("ARM aarch64", "ARM", "x86-64", "x86", "MIPS", "RISC-V", "PowerPC"):
        if a.lower() in desc.lower():
            arch = a
            break
    return {"available": True, "description": desc, "arch": arch,
            "is_elf": "ELF" in desc, "encrypted_hint": "data" == desc.lower()}


def extract_strings(path: str, min_len: int = 5, limit: int = 20000) -> list[str]:
    if not shutil.which("strings"):
        return []
    rc, out, _ = _run(["strings", "-n", str(min_len), path], timeout=120)
    if rc not in (0, None):
        return []
    lines = out.splitlines()
    return lines[:limit]


def scan_secrets(strings_list: list[str]) -> list[dict]:
    """Return POTENTIAL secret hits: [{cwe, detail, sample}]. Samples are redacted."""
    out: list[dict] = []
    seen: set[tuple] = set()
    for s in strings_list:
        for cwe, label, rx in _SECRET_PATTERNS:
            m = rx.search(s)
            if not m:
                continue
            key = (cwe, label, m.group(0)[:12])
            if key in seen:
                continue
            seen.add(key)
            sample = m.group(0)
            redacted = sample[:6] + "…" + f"({len(sample)} chars)"
            out.append({"cwe": cwe, "detail": f"possible {label}", "sample": redacted})
    return out


def _symbols(path: str) -> set[str]:
    names: set[str] = set()
    if shutil.which("nm"):
        for args in (["nm", "-D", "--defined-only", path], ["nm", "-u", path]):
            rc, out, _ = _run(args)
            if rc == 0:
                for ln in out.splitlines():
                    parts = ln.split()
                    if parts:
                        names.add(parts[-1])
    if not names and shutil.which("objdump"):
        rc, out, _ = _run(["objdump", "-T", path])
        if rc == 0:
            for ln in out.splitlines():
                parts = ln.split()
                if parts:
                    names.add(parts[-1])
    return names


def dangerous_imports(path: str) -> list[dict]:
    """Imported/referenced dangerous functions, as POTENTIAL signals."""
    # Normalise symbol names: drop version suffix (strcpy@GLIBC_2.2.5 -> strcpy)
    # and any leading underscore the toolchain may add.
    base = {s.split("@", 1)[0].lstrip("_") for s in _symbols(path)}
    out = []
    for name, cwe in DANGEROUS_IMPORTS.items():
        if name in base:
            out.append({"cwe": cwe, "detail": f"links/imports dangerous function '{name}'",
                        "symbol": name})
    return out
