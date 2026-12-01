"""Main platform views: dashboard, new research, submissions, jobs, findings,
evidence, reports, settings. All data is scoped to the logged-in user.
"""
from __future__ import annotations

import io
import json
import os

from flask import (Blueprint, Response, abort, current_app, flash, g, redirect,
                   render_template, request, send_file, url_for)

from ..ai.assistant import Assistant
from . import reports, uploads
from .security import login_required

bp = Blueprint("main", __name__)

WEB_PROFILES = ["passive-only", "passive+authorized-metadata"]


# --------------------------------------------------------------- helpers (user scope)
def _store():
    return current_app.store


def _repo():
    return current_app.repo


def _user_session_ids() -> list[str]:
    return [j["session_id"] for j in _store().jobs_for(g.user["id"]) if j["session_id"]]


def _own_session_or_404(sid: str) -> None:
    if sid not in _user_session_ids():
        abort(404)


# ------------------------------------------------------------------------- dashboard
@bp.route("/dashboard")
@login_required
def dashboard():
    jobs = _store().jobs_for(g.user["id"], limit=20)
    totals = {"CONFIRMED": 0, "POTENTIAL": 0, "other": 0}
    findings_total = 0
    for sid in {j["session_id"] for j in jobs if j["session_id"]}:
        for k, v in _repo().counts(sid).items():
            findings_total += v
            totals[k if k in ("CONFIRMED", "POTENTIAL") else "other"] += v
    return render_template("dashboard.html", jobs=jobs[:8], totals=totals,
                           findings_total=findings_total, job_count=len(jobs))


# ----------------------------------------------------------------------- new research
@bp.route("/new")
@login_required
def new_research():
    return render_template("new_research.html")


# ---------------------------------------------------------------------- web security
@bp.route("/web", methods=["GET", "POST"])
@login_required
def web_security():
    if request.method == "POST":
        url = (request.form.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            flash("Enter a valid http(s) URL.", "error")
            return redirect(url_for("main.web_security"))
        authorized = request.form.get("authorized") == "on"
        approve = request.form.get("approve_active") == "on"
        scope = [s.strip() for s in (request.form.get("scope") or "").split(",") if s.strip()]
        profile = request.form.get("profile") or "passive-only"
        artifacts = {
            "js": request.form.get("js") or "",
            "jwt": (request.form.get("jwt") or "").strip(),
            "headers": _parse_headers(request.form.get("headers") or ""),
        }
        burp = request.files.get("burp")
        if burp and burp.filename:
            artifacts["burp_bytes"] = burp.read()
        do_active = profile == "passive+authorized-metadata"
        jid = _store().create_job(g.user["id"], "web", url, profile=profile)
        _store().add_log(jid, "info", f"submitted web job for {url} "
                         f"(authorized={authorized}, active={do_active and authorized})")
        current_app.jobs.submit_web(jid, url, authorized and do_active, scope, artifacts,
                                    approve=approve and authorized)
        flash("Web research job started.", "ok")
        return redirect(url_for("main.job_detail", job_id=jid))
    return render_template("web_security.html", profiles=WEB_PROFILES)


def _parse_headers(text: str) -> dict:
    text = text.strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        out = {}
        for line in text.splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                out[k.strip()] = v.strip()
        return out


# ------------------------------------------------------------------ firmware / source
@bp.route("/firmware", methods=["GET", "POST"])
@login_required
def firmware():
    if request.method == "POST":
        return _handle_upload(kind="firmware")
    return render_template("firmware.html", allowed=sorted(uploads.ALLOWED_EXT))


@bp.route("/source", methods=["GET", "POST"])
@login_required
def source():
    if request.method == "POST":
        return _handle_upload(kind="source")
    return render_template("source.html", allowed=sorted(uploads.SOURCE_ARCHIVE_EXT))


def _handle_upload(kind: str):
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Choose a file to upload.", "error")
        return redirect(url_for(f"main.{kind}"))
    from werkzeug.utils import secure_filename
    filename = secure_filename(f.filename)
    try:
        ext = uploads.validate_filename(filename)
        if kind == "source" and ext not in uploads.SOURCE_ARCHIVE_EXT:
            raise uploads.UploadError(f"source analysis needs a source archive "
                                      f"({', '.join(sorted(uploads.SOURCE_ARCHIVE_EXT))})")
    except uploads.UploadError as e:
        flash(str(e), "error")
        return redirect(url_for(f"main.{kind}"))

    jid = _store().create_job(g.user["id"], kind, filename, filename=filename)
    job_dir = os.path.join(current_app.config["UPLOAD_ROOT"], jid)
    dest = os.path.join(job_dir, filename)
    try:
        size, sha = uploads.save_stream(f.stream, dest)
    except uploads.UploadError as e:
        _store().update_job(jid, status="failed", error=str(e))
        flash(str(e), "error")
        return redirect(url_for(f"main.{kind}"))
    _store().update_job(jid, sha256=sha)
    _store().add_log(jid, "info", f"stored {filename} ({size} bytes) sha256={sha}")

    if kind == "source" or ext in uploads.SOURCE_ARCHIVE_EXT:
        extract_dir = os.path.join(job_dir, "extracted")
        try:
            files = uploads.extract_archive(dest, extract_dir)
        except uploads.UploadError as e:
            _store().update_job(jid, status="failed", error=str(e))
            _store().add_log(jid, "error", f"extraction refused: {e}")
            flash(f"Archive rejected: {e}", "error")
            return redirect(url_for(f"main.{kind}"))
        _store().add_log(jid, "info", f"safely extracted {len(files)} files")
        current_app.jobs.submit_source(jid, extract_dir, filename)
    else:
        current_app.jobs.submit_firmware(jid, dest, filename)
    flash(f"{kind.capitalize()} analysis job started.", "ok")
    return redirect(url_for("main.job_detail", job_id=jid))


# ------------------------------------------------------------------------------ jobs
@bp.route("/jobs")
@login_required
def jobs_list():
    return render_template("jobs.html", jobs=_store().jobs_for(g.user["id"]))


@bp.route("/jobs/<job_id>")
@login_required
def job_detail(job_id):
    if not _store().job_owned_by(job_id, g.user["id"]):
        abort(404)
    job = _store().job(job_id)
    logs = _store().logs_for(job_id)
    findings = _repo().findings(job["session_id"]) if job["session_id"] else []
    return render_template("job_detail.html", job=job, logs=logs, findings=findings)


@bp.route("/jobs/<job_id>/cancel", methods=["POST"])
@login_required
def job_cancel(job_id):
    if not _store().job_owned_by(job_id, g.user["id"]):
        abort(404)
    ok = current_app.jobs.cancel(job_id)
    flash("Cancellation requested." if ok else "Job is not running.", "ok" if ok else "error")
    return redirect(url_for("main.job_detail", job_id=job_id))


# -------------------------------------------------------------------------- findings
@bp.route("/findings")
@login_required
def findings_list():
    items = []
    for sid in _user_session_ids():
        for f in _repo().findings(sid):
            f["_sid"] = sid
            items.append(f)
    order = ["CONFIRMED", "POTENTIAL", "KNOWN", "UNRESOLVED", "NOT_REPRODUCED",
             "NOT_REACHABLE", "FIXED", "FALSE_POSITIVE"]
    items.sort(key=lambda f: order.index(f["classification"]) if f["classification"] in order else 99)
    return render_template("findings.html", findings=items)


@bp.route("/finding/<sid>/<fid>")
@login_required
def finding_detail(sid, fid):
    _own_session_or_404(sid)
    f = _repo().finding(fid)
    if not f:
        abort(404)
    evidence = _repo().evidence(f["evidence_ids"])
    assistant = Assistant()
    return render_template("finding.html", f=f, sid=sid, evidence=evidence,
                           ai_mode=assistant.mode)


@bp.route("/finding/<sid>/<fid>/assist", methods=["POST"])
@login_required
def finding_assist(sid, fid):
    _own_session_or_404(sid)
    f = _repo().finding(fid)
    if not f:
        abort(404)
    capability = request.form.get("capability", "explain_path")
    assistant = Assistant()
    evidence = _repo().evidence(f["evidence_ids"])
    if capability == "triage_crash":
        ev_text = " ".join(f"{e['kind']} {e['summary']} {e.get('data','')}" for e in evidence)
        result = assistant.triage_crash(ev_text)
    elif capability == "draft_report":
        result = assistant.draft_report(f, evidence)
    else:
        result = assistant.explain_path(f)
    return render_template("finding.html", f=f, sid=sid, evidence=evidence,
                           ai_mode=assistant.mode, ai_result=result)


# -------------------------------------------------------------------------- evidence
@bp.route("/evidence")
@login_required
def evidence_list():
    items = []
    for sid in _user_session_ids():
        for e in _store().evidence_for_session(sid):
            e["_sid"] = sid
            items.append(e)
    items.sort(key=lambda e: e.get("created", 0), reverse=True)
    return render_template("evidence.html", evidence=items)


# --------------------------------------------------------------------------- reports
@bp.route("/reports")
@login_required
def reports_index():
    jobs = [j for j in _store().jobs_for(g.user["id"]) if j["session_id"]]
    return render_template("reports.html", jobs=jobs)


@bp.route("/reports/<sid>.<fmt>")
@login_required
def report_download(sid, fmt):
    _own_session_or_404(sid)
    repo = _repo()
    if fmt == "md":
        return Response(reports.to_markdown(repo, sid), mimetype="text/markdown")
    if fmt == "json":
        return Response(reports.to_json(repo, sid), mimetype="application/json")
    if fmt == "pdf":
        try:
            pdf = reports.to_pdf(repo, sid)
        except RuntimeError as e:
            flash(str(e), "error")
            return redirect(url_for("main.reports_index"))
        return send_file(io.BytesIO(pdf), mimetype="application/pdf",
                         as_attachment=True, download_name=f"aegis-{sid}.pdf")
    abort(404)


# --------------------------------------------------------------------------- settings
@bp.route("/settings")
@login_required
def settings():
    assistant = Assistant()
    return render_template("settings.html", ai_mode=assistant.mode, ai_model=assistant.model,
                           upload_cap_mb=uploads.MAX_UPLOAD_BYTES // (1024 * 1024),
                           allowed=sorted(uploads.ALLOWED_EXT))
