"""Chat-first conversational interface (ChatGPT-style).

A page renders a conversation; the browser posts messages to a JSON endpoint that runs
the agentic assistant (LLM when keyed, else rule-based tool routing) and persists both
sides. All conversations are user-scoped.
"""
from __future__ import annotations

from flask import (Blueprint, abort, current_app, g, jsonify, redirect,
                   render_template, request, url_for)

from ..ai import chat as chat_mod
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
