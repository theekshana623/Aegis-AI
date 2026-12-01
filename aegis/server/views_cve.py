"""CVE views: dependency/SBOM scan submission and a CVE findings list."""
from __future__ import annotations

import re

from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, url_for)

from .security import login_required

bp = Blueprint("cve", __name__)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


def _store():
    return current_app.store


def _user_session_ids():
    return [j["session_id"] for j in _store().jobs_for(g.user["id"]) if j["session_id"]]


@bp.route("/scan/dependencies", methods=["GET", "POST"])
@login_required
def scan_dependencies():
    if request.method == "POST":
        manifests = []
        pasted = (request.form.get("manifest") or "").strip()
        pasted_name = request.form.get("filename") or "requirements.txt"
        if pasted:
            manifests.append((pasted_name, pasted))
        for f in request.files.getlist("files"):
            if f and f.filename:
                from werkzeug.utils import secure_filename
                data = f.read(5 * 1024 * 1024)  # 5 MB cap for a manifest
                manifests.append((secure_filename(f.filename),
                                  data.decode("utf-8", errors="replace")))
        if not manifests:
            flash("Paste a manifest or upload a lockfile/SBOM.", "error")
            return redirect(url_for("cve.scan_dependencies"))
        label = manifests[0][0] + (f" +{len(manifests)-1}" if len(manifests) > 1 else "")
        jid = _store().create_job(g.user["id"], "sca", label)
        _store().add_log(jid, "info", f"dependency scan: {len(manifests)} manifest(s)")
        current_app.jobs.submit_sca(jid, manifests, label)
        flash("Dependency CVE scan started.", "ok")
        return redirect(url_for("main.job_detail", job_id=jid))
    return render_template("scan_dependencies.html")


@bp.route("/cves")
@login_required
def cve_list():
    items = []
    for sid in _user_session_ids():
        for f in current_app.repo.findings(sid):
            is_cve = bool(_CVE_RE.search(f["title"])) or "@" in (f["location"] or "") \
                or f["classification"] == "KNOWN"
            if is_cve:
                f["_sid"] = sid
                m = _CVE_RE.search(f["title"])
                f["_cve"] = m.group(0) if m else None
                f["_kev"] = "[KEV]" in f["title"]
                items.append(f)
    sev_order = {"critical": 0, "high": 1, "moderate": 2, "medium": 2, "low": 3, "info": 4}
    # KEV (actively exploited) first, then by severity
    items.sort(key=lambda f: (0 if f["_kev"] else 1, sev_order.get((f["severity"] or "").lower(), 5)))
    return render_template("cves.html", cves=items)
