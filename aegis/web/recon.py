"""Passive web reconnaissance parsers: technology/version fingerprint + endpoint
discovery from already-fetched response headers and HTML.

These functions do NO network I/O — the single authorized fetch happens in the
orchestrator behind the Authorizer. Detected tech+version can then be cross-matched
against OSV/NVD. Fingerprints are best-effort signals, not proof.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse


@dataclass(frozen=True)
class Tech:
    name: str
    version: str | None
    source: str          # where it was detected (header/meta/script)
    ecosystem: str | None = None   # OSV ecosystem if matchable


# header-based signatures: header -> (regex, product, ecosystem)
_HEADER_SIGS = [
    ("server", re.compile(r"nginx/?([0-9.]+)?", re.I), "nginx", None),
    ("server", re.compile(r"Apache/?([0-9.]+)?", re.I), "Apache httpd", None),
    ("server", re.compile(r"Microsoft-IIS/?([0-9.]+)?", re.I), "Microsoft IIS", None),
    ("x-powered-by", re.compile(r"PHP/?([0-9.]+)?", re.I), "PHP", None),
    ("x-powered-by", re.compile(r"Express", re.I), "Express", "npm"),
    ("x-powered-by", re.compile(r"ASP\.NET", re.I), "ASP.NET", None),
    ("x-generator", re.compile(r"Drupal\s*([0-9.]+)?", re.I), "Drupal", None),
]

# HTML signatures: regex capturing optional version
_HTML_SIGS = [
    (re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', re.I),
     None, "meta-generator"),
    (re.compile(r'jquery[-.]?([0-9]+\.[0-9]+\.[0-9]+)(?:\.min)?\.js', re.I), "jquery", "script"),
    (re.compile(r'bootstrap[-.]?([0-9]+\.[0-9]+\.[0-9]+)(?:\.min)?\.(?:js|css)', re.I),
     "bootstrap", "script"),
    (re.compile(r'angular[-.]?([0-9]+\.[0-9]+\.[0-9]+)', re.I), "angular", "script"),
    (re.compile(r'react(?:-dom)?[-.@]([0-9]+\.[0-9]+\.[0-9]+)', re.I), "react", "script"),
    (re.compile(r'vue[-.@]?([0-9]+\.[0-9]+\.[0-9]+)', re.I), "vue", "script"),
    (re.compile(r'lodash[-.@]?([0-9]+\.[0-9]+\.[0-9]+)', re.I), "lodash", "script"),
    (re.compile(r'/wp-content/|wp-includes', re.I), "WordPress", "html"),
]

_JS_ECOSYSTEM = {"jquery": "npm", "bootstrap": "npm", "angular": "npm", "react": "npm",
                 "vue": "npm", "lodash": "npm"}


def fingerprint(headers: dict[str, str], html: str = "") -> list[Tech]:
    out: list[Tech] = []
    h = {k.lower(): v for k, v in (headers or {}).items()}
    for hdr, rx, product, eco in _HEADER_SIGS:
        val = h.get(hdr)
        if val:
            m = rx.search(val)
            if m:
                ver = m.group(1) if m.lastindex else None
                out.append(Tech(product, ver, f"header:{hdr}", eco))
    for rx, product, src in _HTML_SIGS:
        m = rx.search(html or "")
        if m:
            if product is None:  # meta generator: name [version]
                gen = m.group(1)
                gm = re.match(r"([A-Za-z0-9 ._-]+?)\s*([0-9]+\.[0-9][0-9.]*)?$", gen.strip())
                name = gm.group(1).strip() if gm else gen.strip()
                ver = gm.group(2) if gm and gm.lastindex and gm.group(2) else None
                out.append(Tech(name, ver, src, None))
            else:
                ver = m.group(1) if m.lastindex else None
                out.append(Tech(product, ver, src, _JS_ECOSYSTEM.get(product)))
    # de-dup by (name, version)
    seen, uniq = set(), []
    for t in out:
        key = (t.name.lower(), t.version)
        if key not in seen:
            seen.add(key)
            uniq.append(t)
    return uniq


_HREF = re.compile(r'(?:href|src|action)=["\']([^"\'#]+)["\']', re.I)
_API = re.compile(r'["\'](/(?:api|v[0-9]|rest|graphql)[A-Za-z0-9_/\-.]*)["\']')


def discover_endpoints(html: str, base_url: str = "") -> dict:
    links, scripts, apis = set(), set(), set()
    for m in _HREF.finditer(html or ""):
        u = m.group(1)
        if u.startswith(("javascript:", "mailto:", "data:")):
            continue
        full = urljoin(base_url, u) if base_url else u
        if u.endswith(".js") or ".js?" in u:
            scripts.add(full)
        else:
            links.add(full)
    for m in _API.finditer(html or ""):
        apis.add(m.group(1))
    same_host = base_url and urlparse(base_url).hostname
    def _keep(u):
        if not same_host:
            return True
        try:
            hu = urlparse(u).hostname
            return hu is None or hu == same_host
        except ValueError:
            return True
    return {"links": sorted(u for u in links if _keep(u))[:100],
            "scripts": sorted(u for u in scripts if _keep(u))[:100],
            "apis": sorted(apis)[:100]}
