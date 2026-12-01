"""Auth + per-user isolation + CSRF for the platform."""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
pytest.importorskip("flask")
from aegis.server.app import create_app


def _app():
    os.environ["AEGIS_SECRET_KEY"] = "test-secret"
    app = create_app(tempfile.mktemp(suffix=".db"))
    app.testing = True
    return app


def _csrf(client, path):
    html = client.get(path).get_data(as_text=True)
    return html.split('name="_csrf" value="')[1].split('"')[0]


def _register(client, user, pw="password123"):
    return client.post("/register", data={"_csrf": _csrf(client, "/register"),
                       "username": user, "password": pw}, follow_redirects=True)


def test_requires_login_redirect():
    c = _app().test_client()
    r = c.get("/")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_register_login_logout():
    app = _app(); c = app.test_client()
    r = _register(c, "alice")
    # lands on the chat home after registering
    assert r.status_code == 200 and "Aegis Research Assistant" in r.get_data(as_text=True)
    # the dashboard greets the user
    assert "Welcome, alice" in c.get("/dashboard").get_data(as_text=True)
    # logout
    c.post("/logout", data={"_csrf": _csrf(c, "/settings")}, follow_redirects=True)
    assert c.get("/").status_code == 302
    # login again -> chat home
    r = c.post("/login", data={"_csrf": _csrf(c, "/login"),
               "username": "alice", "password": "password123"}, follow_redirects=True)
    assert "Aegis Research Assistant" in r.get_data(as_text=True)


def test_password_hashed_not_plaintext():
    app = _app(); c = app.test_client()
    _register(c, "carol", "supersecret1")
    u = app.store.user_by_name("carol")
    assert u["password_hash"] != "supersecret1" and "supersecret1" not in u["password_hash"]


def test_csrf_required_on_post():
    c = _app().test_client()
    # missing token -> 400
    assert c.post("/register", data={"username": "x", "password": "password123"}).status_code == 400


def test_per_user_job_isolation():
    app = _app()
    c1 = app.test_client(); _register(c1, "alice")
    jid = app.store.create_job(app.store.user_by_name("alice")["id"], "web", "https://a.test")
    # second user cannot see alice's job
    c2 = app.test_client(); _register(c2, "mallory")
    assert c2.get(f"/jobs/{jid}").status_code == 404


def test_first_user_is_admin():
    app = _app(); c = app.test_client()
    _register(c, "firstuser")
    assert app.store.user_by_name("firstuser")["role"] == "admin"
    c2 = app.test_client(); _register(c2, "seconduser")
    assert app.store.user_by_name("seconduser")["role"] == "researcher"


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
