"""External-tool integrations. Each honestly reports availability and NEVER claims
a run that did not happen. Active tools go through the Authorizer.
"""
from __future__ import annotations

import json
import shutil
import subprocess


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def run_semgrep(path: str, config: str = "auto", timeout: int = 900) -> dict:
    """PASSIVE static analysis of local source. Returns parsed results or a status."""
    if not tool_available("semgrep"):
        return {"status": "unavailable", "tool": "semgrep", "results": []}
    try:
        p = subprocess.run(
            ["semgrep", "scan", "--config", config, "--json", "--quiet",
             "--metrics=off", path],
            capture_output=True, text=True, timeout=timeout)
        data = json.loads(p.stdout or "{}")
        res = [{"check_id": r.get("check_id"),
                "path": r.get("path"),
                "line": r.get("start", {}).get("line"),
                "severity": r.get("extra", {}).get("severity"),
                "message": r.get("extra", {}).get("message", "")[:300]}
               for r in data.get("results", [])]
        return {"status": "ran", "tool": "semgrep", "results": res}
    except Exception as e:  # noqa: BLE001
        return {"status": f"error: {e}", "tool": "semgrep", "results": []}


def run_nuclei(url: str, authorizer, target, templates: str | None = None,
               rate_limit: int = 20, timeout: int = 600) -> dict:
    """ACTIVE scan — gated. Refuses unless Authorizer approves this exact url."""
    authorizer.check_active(target, url, f"nuclei-scan:{url}")  # raises if not allowed
    if not tool_available("nuclei"):
        return {"status": "unavailable", "tool": "nuclei", "results": []}
    cmd = ["nuclei", "-u", url, "-jsonl", "-silent", "-rate-limit", str(rate_limit)]
    if templates:
        cmd += ["-t", templates]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        results = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
        return {"status": "ran", "tool": "nuclei", "results": results}
    except Exception as e:  # noqa: BLE001
        return {"status": f"error: {e}", "tool": "nuclei", "results": []}
