"""Minimal Burp Suite export parser (passive).

Accepts either a Burp XML export (`<items><item>` with base64 request/response) or a
raw HTTP response text file. Returns a list of items with parsed response headers and
any bearer token / endpoints found — all consumed by passive analyzers only.
"""
from __future__ import annotations

import base64
import re

# Untrusted input: use defusedxml to block XXE / billion-laughs. Fall back to a
# hardened stdlib parse that rejects DOCTYPE/ENTITY if defusedxml is unavailable.
try:
    from defusedxml import ElementTree as ET
    from defusedxml.common import DefusedXmlException
    _DEFUSED = True
except ImportError:  # pragma: no cover
    from xml.etree import ElementTree as ET  # noqa: S405
    DefusedXmlException = Exception
    _DEFUSED = False


def _split_http(raw: str) -> tuple[dict[str, str], str]:
    """Split a raw HTTP message into (headers dict, body)."""
    raw = raw.replace("\r\n", "\n")
    head, _, body = raw.partition("\n\n")
    headers: dict[str, str] = {}
    for line in head.splitlines()[1:]:  # skip status/request line
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
    return headers, body


def parse(content: bytes) -> list[dict]:
    text = content.decode("utf-8", errors="replace").lstrip()
    items: list[dict] = []
    if text.startswith("<?xml") or text.lstrip().startswith("<items"):
        if not _DEFUSED and re.search(r"<!(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
            return items  # refuse DTD/entities when we can't use a defused parser
        try:
            root = ET.fromstring(text)
        except (ET.ParseError, DefusedXmlException):
            return items
        for item in root.findall(".//item"):
            url = (item.findtext("url") or "").strip()
            req_el, resp_el = item.find("request"), item.find("response")
            req = _decode(req_el)
            resp = _decode(resp_el)
            req_headers, _ = _split_http(req) if req else ({}, "")
            resp_headers, resp_body = _split_http(resp) if resp else ({}, "")
            items.append(_item(url, req_headers, resp_headers, resp_body))
        return items
    # Fallback: treat the whole file as one raw HTTP response.
    headers, body = _split_http(text)
    items.append(_item("", {}, headers, body))
    return items


def _decode(el) -> str:
    if el is None or el.text is None:
        return ""
    if el.get("base64") == "true":
        try:
            return base64.b64decode(el.text).decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return ""
    return el.text


_BEARER = re.compile(r"[Bb]earer\s+([A-Za-z0-9_\-.]+)")


def _item(url: str, req_headers: dict, resp_headers: dict, resp_body: str) -> dict:
    auth = req_headers.get("Authorization", "")
    m = _BEARER.search(auth)
    return {"url": url, "request_headers": req_headers, "response_headers": resp_headers,
            "response_body": resp_body, "bearer": m.group(1) if m else None}
