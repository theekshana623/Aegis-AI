"""Extract component@version tokens from firmware strings for CVE candidate lookup.

These are HEURISTIC candidates (a version string is not proof the vulnerable code path
is present or reachable) and are always reported as POTENTIAL / "verify".
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# (regex, canonical product name). Each must capture the version in group 1.
_PATTERNS = [
    (re.compile(r"OpenSSL\s+([0-9]+\.[0-9]+\.[0-9]+[a-z]?)"), "OpenSSL"),
    (re.compile(r"BusyBox\s+v?([0-9]+\.[0-9]+\.[0-9]+)"), "BusyBox"),
    (re.compile(r"[Dd]ropbear[_ ]v?([0-9]+\.[0-9]+)"), "Dropbear SSH"),
    (re.compile(r"lighttpd[/ ]([0-9]+\.[0-9]+\.[0-9]+)"), "lighttpd"),
    (re.compile(r"\bzlib\s+([0-9]+\.[0-9]+\.[0-9]+)"), "zlib"),
    (re.compile(r"dnsmasq[- ]([0-9]+\.[0-9]+)"), "dnsmasq"),
    (re.compile(r"Linux version ([0-9]+\.[0-9]+(?:\.[0-9]+)?)"), "Linux Kernel"),
    (re.compile(r"\bcurl/([0-9]+\.[0-9]+\.[0-9]+)"), "curl"),
    (re.compile(r"GnuTLS\s+([0-9]+\.[0-9]+\.[0-9]+)"), "GnuTLS"),
    (re.compile(r"\bhostapd\s+v?([0-9]+\.[0-9]+)"), "hostapd"),
    (re.compile(r"\bwpa_supplicant\s+v?([0-9]+\.[0-9]+)"), "wpa_supplicant"),
    (re.compile(r"\bPython\s+([0-9]+\.[0-9]+\.[0-9]+)"), "Python"),
    (re.compile(r"\bU-Boot\s+([0-9]{4}\.[0-9]+)"), "Das U-Boot"),
]


@dataclass(frozen=True)
class SoftwareHit:
    product: str
    version: str


def extract_components(strings_list: list[str]) -> list[SoftwareHit]:
    out: set[SoftwareHit] = set()
    for s in strings_list:
        for rx, product in _PATTERNS:
            m = rx.search(s)
            if m:
                out.add(SoftwareHit(product, m.group(1)))
    return sorted(out, key=lambda h: (h.product, h.version))
