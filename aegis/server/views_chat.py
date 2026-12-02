"""Chat-first conversational interface (ChatGPT-style).

A page renders a conversation; the browser posts messages to a JSON endpoint that runs
the agentic assistant (LLM when keyed, else rule-based tool routing) and persists both
sides. All conversations are user-scoped.
"""
from __future__ import annotations

import json
import os

from flask import (Blueprint, Response, abort, current_app, g, jsonify, redirect,
                   render_template, request, stream_with_context, url_for)

from ..ai import chat as chat_mod
from . import uploads
from .security import login_required

bp = Blueprint("chat", __name__)

SUGGESTIONS = [
    "Look up CVE-2021-44228",
    "Scan these dependencies (paste a requirements.txt / package-lock.json)",
    "How many findings do I have?",
    "How do I analyze a firmware image?",
]


def _store():
    return current_app.store


def _ctx() -> chat_mod.ChatContext:
    sids = [j["session_id"] for j in _store().jobs_for(g.user["id"]) if j["session_id"]]
    return chat_mod.ChatContext(current_app.repo, _store(), sids)


@bp.route("/")
@login_required
def home():
    convs = _store().conversations_for(g.user["id"])
    if not convs:
        cid = _store().create_conversation(g.user["id"])
        return redirect(url_for("chat.conversation", cid=cid))
    return redirect(url_for("chat.conversation", cid=convs[0]["id"]))


@bp.route("/chat/new", methods=["POST"])
@login_required
def new():
    cid = _store().create_conversation(g.user["id"])
    return redirect(url_for("chat.conversation", cid=cid))


@bp.route("/c/<cid>")
@login_required
def conversation(cid):
    if not _store().conversation_owned_by(cid, g.user["id"]):
        abort(404)
    convs = _store().conversations_for(g.user["id"])
    msgs = _store().messages_for(cid)
    import json
    for m in msgs:
        try:
            m["cards"] = json.loads(m["meta"]) if m["meta"] else []
        except ValueError:
            m["cards"] = []
    assistant = chat_mod.Assistant()
    return render_template("chat.html", cid=cid, conversations=convs, messages=msgs,
                           suggestions=SUGGESTIONS, ai_mode=assistant.mode)


@bp.route("/api/chat/<cid>", methods=["POST"])
@login_required
def api_message(cid):
    if not _store().conversation_owned_by(cid, g.user["id"]):
        abort(404)
    import json
    message = (request.json or {}).get("message", "").strip() if request.is_json \
        else (request.form.get("message") or "").strip()
    if not message:
        return jsonify({"error": "empty message"}), 400
    _store().add_message(cid, "user", message)
    # title the conversation from the first user message
    conv = _store().conversation(cid)
    if conv and conv["title"] == "New chat":
        _store().rename_conversation(cid, message[:60])

    history = [{"role": m["role"], "content": m["content"]}
               for m in _store().messages_for(cid) if m["role"] in ("user", "assistant")]
    result = chat_mod.respond(_ctx(), history)
    cards = result.get("cards", [])
    _store().add_message(cid, "assistant", result.get("text", ""), json.dumps(cards))
    return jsonify({"text": result.get("text", ""), "cards": cards,
                    "mode": result.get("mode", "rule-based"),
                    "tool": result.get("tool")})


@bp.route("/api/chat/<cid>/stream", methods=["POST"])
@login_required
def api_stream(cid):
    if not _store().conversation_owned_by(cid, g.user["id"]):
        abort(404)
    message = (request.json or {}).get("message", "").strip() if request.is_json \
        else (request.form.get("message") or "").strip()
    if not message:
        return jsonify({"error": "empty message"}), 400
    _store().add_message(cid, "user", message)
    conv = _store().conversation(cid)
    if conv and conv["title"] == "New chat":
        _store().rename_conversation(cid, message[:60])
    history = [{"role": m["role"], "content": m["content"]}
               for m in _store().messages_for(cid) if m["role"] in ("user", "assistant")]
    ctx = _ctx()
    store = _store()

    @stream_with_context
    def generate():
        acc, cards, mode = [], [], "rule-based"
        for kind, payload in chat_mod.stream_respond(ctx, history):
            if kind == "delta":
                acc.append(payload)
                yield "data: " + json.dumps({"delta": payload}) + "\n\n"
            else:
                cards = payload.get("cards", [])
                mode = payload.get("mode", "rule-based")
                yield "data: " + json.dumps({"done": True, "cards": cards, "mode": mode}) + "\n\n"
        store.add_message(cid, "assistant", "".join(acc), json.dumps(cards))

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@bp.route("/api/chat/<cid>/upload", methods=["POST"])
@login_required
def api_upload(cid):
    if not _store().conversation_owned_by(cid, g.user["id"]):
        abort(404)
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify({"error": "no file"}), 400
    from werkzeug.utils import secure_filename
    filename = secure_filename(f.filename)
    ext = uploads.ext_of(filename)
    # firmware / source archive -> start a gated, tracked job
    if ext in uploads.ALLOWED_EXT:
        try:
            uploads.validate_filename(filename)
        except uploads.UploadError as e:
            return jsonify({"text": f"Upload rejected: {e}", "cards": []})
        jid = _store().create_job(g.user["id"], "firmware" if ext in uploads.FIRMWARE_EXT
                                  else "source", filename, filename=filename)
        job_dir = os.path.join(current_app.config["UPLOAD_ROOT"], jid)
        dest = os.path.join(job_dir, filename)
        try:
            size, sha = uploads.save_stream(f.stream, dest)
        except uploads.UploadError as e:
            _store().update_job(jid, status="failed", error=str(e))
            return jsonify({"text": f"Upload rejected: {e}", "cards": []})
        _store().update_job(jid, sha256=sha)
        if ext in uploads.SOURCE_ARCHIVE_EXT:
            extract_dir = os.path.join(job_dir, "extracted")
            try:
                uploads.extract_archive(dest, extract_dir)
            except uploads.UploadError as e:
                _store().update_job(jid, status="failed", error=str(e))
                return jsonify({"text": f"Archive rejected: {e}", "cards": []})
            current_app.jobs.submit_source(jid, extract_dir, filename)
        else:
            current_app.jobs.submit_firmware(jid, dest, filename)
        text = (f"Started a tracked analysis job for **{filename}** (SHA-256 `{sha[:16]}…`). "
                "I'll analyze it safely — it's never executed.")
        cards = [{"type": "link", "label": "View job", "href": f"/jobs/{jid}"}]
        _store().add_message(cid, "user", f"[uploaded {filename}]")
        _store().add_message(cid, "assistant", text, json.dumps(cards))
        return jsonify({"text": text, "cards": cards})
    # text / code / log -> inject as context and analyze
    data = f.read(64 * 1024).decode("utf-8", errors="replace")
    _store().add_message(cid, "user", f"[attached {filename}]\n```\n{data[:8000]}\n```")
    history = [{"role": m["role"], "content": m["content"]}
               for m in _store().messages_for(cid) if m["role"] in ("user", "assistant")]
    result = chat_mod.respond(_ctx(), history)
    _store().add_message(cid, "assistant", result.get("text", ""),
                         json.dumps(result.get("cards", [])))
    return jsonify({"text": result.get("text", ""), "cards": result.get("cards", [])})
