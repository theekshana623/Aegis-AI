"""Flask application factory for the Aegis Research AI platform.

Run (dev):   python3 -m aegis.server
Run (prod):  gunicorn "aegis.server.app:create_app()"
"""
from __future__ import annotations

import os
import secrets

from flask import Flask, g, render_template

from ..core.db import Store
from ..webui.data import Repo
from .db import PlatformStore
from .jobs import JobManager
from .security import check_csrf, csrf_token, load_current_user
from . import auth, views, views_chat, views_cve


def _secret_key(instance_dir: str) -> str:
    """Stable secret key so sessions survive server restarts.
    Priority: env var -> a persisted file -> a freshly generated+persisted key."""
    env = os.environ.get("AEGIS_SECRET_KEY")
    if env:
        return env
    path = os.path.join(instance_dir, ".secret_key")
    try:
        with open(path) as f:
            key = f.read().strip()
        if key:
            return key
    except OSError:
        pass
    key = secrets.token_hex(32)
    try:
        os.makedirs(instance_dir, exist_ok=True)
        with open(path, "w") as f:
            f.write(key)
        os.chmod(path, 0o600)
    except OSError:
        pass  # fall back to an in-memory key (sessions won't survive restart)
    return key


def create_app(db_path: str | None = None) -> Flask:
    db_path = db_path or os.environ.get("AEGIS_DB", "instance/aegis.db")
    instance_dir = os.path.dirname(db_path) or "."
    os.makedirs(instance_dir, exist_ok=True)
    # Ensure engine tables exist (so read views work before any job runs).
    Store(db_path).close()

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=_secret_key(instance_dir),
        MAX_CONTENT_LENGTH=120 * 1024 * 1024,   # hard request cap (> upload cap)
        UPLOAD_ROOT=os.environ.get("AEGIS_UPLOADS", "instance/uploads"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    app.db_path = db_path
    app.store = PlatformStore(db_path)
    app.repo = Repo(db_path)
    app.jobs = JobManager(app.store, db_path)

    @app.before_request
    def _before():
        load_current_user()
        check_csrf()

    @app.context_processor
    def _ctx():
        return {"csrf_token": csrf_token, "current_user": g.get("user")}

    app.register_blueprint(auth.bp)
    app.register_blueprint(chat_home := views_chat.bp)
    app.register_blueprint(views_cve.bp)
    app.register_blueprint(views.bp)

    @app.errorhandler(400)
    def _400(e):
        return render_template("error.html", code=400, message=str(e)), 400

    @app.errorhandler(403)
    def _403(e):
        return render_template("error.html", code=403, message=str(e)), 403

    @app.errorhandler(404)
    def _404(e):
        return render_template("error.html", code=404, message="Not found"), 404

    @app.route("/healthz")
    def healthz():
        return {"status": "ok", "db": os.path.basename(db_path)}

    return app


if __name__ != "__main__":
    try:
        app = create_app()
    except Exception:  # pragma: no cover
        app = None
