"""Session security: login gate, current-user lookup, and a minimal CSRF token.

No external auth deps. Passwords are hashed with werkzeug; the login state is a
signed Flask session cookie. CSRF uses a per-session random token compared on POST.
"""
from __future__ import annotations

import functools
import secrets

from flask import abort, current_app, g, redirect, request, session, url_for


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("uid"):
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def load_current_user() -> None:
    """Populate ``g.user`` from the session (called before each request)."""
    uid = session.get("uid")
    g.user = current_app.store.user_by_id(uid) if uid else None


def csrf_token() -> str:
    tok = session.get("_csrf")
    if not tok:
        tok = secrets.token_urlsafe(32)
        session["_csrf"] = tok
    return tok


def check_csrf() -> None:
    if request.method == "POST":
        sent = request.form.get("_csrf") or request.headers.get("X-CSRF-Token")
        if not sent or sent != session.get("_csrf"):
            abort(400, "CSRF token missing or invalid")
