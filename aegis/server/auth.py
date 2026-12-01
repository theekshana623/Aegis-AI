"""Authentication blueprint: register, login, logout.

Full multi-user: each account has a hashed password and owns its own jobs/findings.
"""
from __future__ import annotations

import re

from flask import (Blueprint, current_app, flash, g, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

bp = Blueprint("auth", __name__)

_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.get("user"):
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""
        error = None
        if not _NAME_RE.match(username):
            error = "Username must be 3–32 chars (letters, digits, _ . -)."
        elif len(password) < 8:
            error = "Password must be at least 8 characters."
        elif current_app.store.user_by_name(username):
            error = "That username is taken."
        if error:
            flash(error, "error")
        else:
            # First registered user becomes admin; the rest are researchers.
            role = "admin" if current_app.store.user_count() == 0 else "researcher"
            uid = current_app.store.create_user(
                username, email, generate_password_hash(password), role)
            session.clear()
            session["uid"] = uid
            flash("Account created. Welcome to Aegis.", "ok")
            return redirect(url_for("main.dashboard"))
    return render_template("auth/register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.get("user"):
        return redirect(url_for("main.dashboard"))
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        user = current_app.store.user_by_name(username)
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["uid"] = user["id"]
            nxt = request.args.get("next")
            return redirect(nxt if nxt and nxt.startswith("/") else url_for("main.dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("auth/login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Signed out.", "ok")
    return redirect(url_for("auth.login"))
