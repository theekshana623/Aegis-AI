"""Parse dependency manifests / lockfiles / SBOMs into components.

Returns a list of ``Component(ecosystem, name, version)`` using OSV ecosystem names
(PyPI, npm, Maven, crates.io, Go, RubyGems, Packagist). Parsing is best-effort and
tolerant; unknown formats yield an empty list (reported honestly upstream).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Component:
    ecosystem: str
    name: str
    version: str


def _dedupe(items: list[Component]) -> list[Component]:
    seen, out = set(), []
    for c in items:
        key = (c.ecosystem, c.name.lower(), c.version)
        if c.version and key not in seen:
            seen.add(key)
            out.append(c)
    return out


# --- requirements.txt (PyPI) ---
_REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+!]+)")


def parse_requirements(text: str) -> list[Component]:
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_RE.match(line)
        if m:
            out.append(Component("PyPI", m.group(1), m.group(2)))
    return out


# --- package-lock.json / package.json / yarn.lock (npm) ---
def parse_npm(text: str, filename: str = "") -> list[Component]:
    out: list[Component] = []
    name = filename.lower()
    if name.endswith("yarn.lock") or "\n__metadata" in text or '@npm:' in text:
        # yarn v1/v2 lock: blocks "pkg@range:\n  version \"x\""
        cur = None
        for line in text.splitlines():
            head = re.match(r'^"?([^@"][^@]*)@', line)
            if head and line.rstrip().endswith(":"):
                cur = head.group(1)
            v = re.match(r'\s+version:?\s+"?([0-9][^"\s]+)"?', line)
            if v and cur:
                out.append(Component("npm", cur, v.group(1)))
                cur = None
        return _dedupe(out)
    try:
        data = json.loads(text)
    except ValueError:
        return out
    # package-lock v2/v3: "packages": {"node_modules/x": {"version": ...}}
    for path, meta in (data.get("packages") or {}).items():
        if path and isinstance(meta, dict) and meta.get("version"):
            nm = path.split("node_modules/")[-1]
            if nm:
                out.append(Component("npm", nm, meta["version"]))
    # v1: "dependencies": {name: {"version": ...}}
    def walk(deps):
        for nm, meta in (deps or {}).items():
            if isinstance(meta, dict) and meta.get("version"):
                out.append(Component("npm", nm, meta["version"]))
                walk(meta.get("dependencies"))
    walk(data.get("dependencies"))
    # plain package.json (ranges, not exact — only keep pinned)
    for section in ("dependencies", "devDependencies"):
        for nm, ver in (data.get(section) or {}).items():
            if isinstance(ver, str):
                m = re.match(r"^[=v]?([0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.\-+]*)$", ver.strip())
                if m:
                    out.append(Component("npm", nm, m.group(1)))
    return _dedupe(out)


# --- Cargo.lock (crates.io), go.mod (Go), Gemfile.lock (RubyGems), composer.lock ---
def parse_cargo(text: str) -> list[Component]:
    out, name = [], None
    for line in text.splitlines():
        n = re.match(r'name\s*=\s*"([^"]+)"', line)
        v = re.match(r'version\s*=\s*"([^"]+)"', line)
        if n:
            name = n.group(1)
        elif v and name:
            out.append(Component("crates.io", name, v.group(1)))
            name = None
    return _dedupe(out)


def parse_gomod(text: str) -> list[Component]:
    out = []
    # handles both "require name vX" (single line) and block entries "\tname vX"
    for m in re.finditer(r'^\s*(?:require\s+)?([a-z0-9][a-z0-9.\-/]+)\s+v([0-9][^\s/]+)',
                         text, re.MULTILINE):
        if m.group(1) != "module":
            out.append(Component("Go", m.group(1), m.group(2)))
    return _dedupe(out)


def parse_gemfile_lock(text: str) -> list[Component]:
    out = []
    for m in re.finditer(r"^\s{4}([a-zA-Z0-9_\-]+)\s+\(([0-9][^)]+)\)", text, re.MULTILINE):
        out.append(Component("RubyGems", m.group(1), m.group(2)))
    return _dedupe(out)


def parse_composer_lock(text: str) -> list[Component]:
    out = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for pkg in (data.get("packages") or []) + (data.get("packages-dev") or []):
        if pkg.get("name") and pkg.get("version"):
            out.append(Component("Packagist", pkg["name"], pkg["version"].lstrip("v")))
    return _dedupe(out)


def parse_pom(text: str) -> list[Component]:
    out = []
    for m in re.finditer(
            r"<dependency>.*?<groupId>([^<]+)</groupId>.*?<artifactId>([^<]+)</artifactId>"
            r".*?<version>([^<]+)</version>.*?</dependency>", text, re.DOTALL):
        g, a, v = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
        if not v.startswith("$"):
            out.append(Component("Maven", f"{g}:{a}", v))
    return _dedupe(out)


# --- SBOM (CycloneDX / SPDX JSON) ---
_PURL_ECO = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "cargo": "crates.io",
             "golang": "Go", "gem": "RubyGems", "composer": "Packagist"}


def _from_purl(purl: str) -> Component | None:
    m = re.match(r"pkg:([^/]+)/(.+)@([^?#]+)", purl)
    if not m:
        return None
    eco = _PURL_ECO.get(m.group(1).lower())
    name = m.group(2)
    if eco == "Maven":
        name = name.replace("/", ":", 1)
    return Component(eco or m.group(1), name, m.group(3)) if eco else None


def parse_sbom(text: str) -> list[Component]:
    out = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    # CycloneDX: components[].purl
    for comp in data.get("components", []) or []:
        if comp.get("purl"):
            c = _from_purl(comp["purl"])
            if c:
                out.append(c)
    # SPDX: packages[].externalRefs[].referenceLocator (purl)
    for pkg in data.get("packages", []) or []:
        for ref in pkg.get("externalRefs", []) or []:
            loc = ref.get("referenceLocator", "")
            if loc.startswith("pkg:"):
                c = _from_purl(loc)
                if c:
                    out.append(c)
    return _dedupe(out)


_DISPATCH = [
    ("requirements", lambda t, f: parse_requirements(t)),
    ("package-lock.json", lambda t, f: parse_npm(t, f)),
    ("package.json", lambda t, f: parse_npm(t, f)),
    ("yarn.lock", lambda t, f: parse_npm(t, f)),
    ("cargo.lock", lambda t, f: parse_cargo(t)),
    ("go.mod", lambda t, f: parse_gomod(t)),
    ("go.sum", lambda t, f: parse_gomod(t)),
    ("gemfile.lock", lambda t, f: parse_gemfile_lock(t)),
    ("composer.lock", lambda t, f: parse_composer_lock(t)),
    ("pom.xml", lambda t, f: parse_pom(t)),
]


def parse(text: str, filename: str = "") -> list[Component]:
    """Dispatch by filename; fall back to content sniffing (SBOM / requirements)."""
    name = (filename or "").lower()
    for key, fn in _DISPATCH:
        if key in name:
            return fn(text, name)
    stripped = text.lstrip()
    if stripped.startswith("{"):
        sbom = parse_sbom(text)
        if sbom:
            return sbom
        npm = parse_npm(text, name)
        if npm:
            return npm
        return parse_composer_lock(text)
    # default: treat as requirements.txt-style
    return parse_requirements(text)
