"""Web recon: technology/version fingerprint + endpoint discovery (offline)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.web import recon


def test_fingerprint_from_headers():
    techs = recon.fingerprint({"Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.3"}, "")
    names = {(t.name, t.version) for t in techs}
    assert ("nginx", "1.18.0") in names and ("PHP", "7.4.3") in names


def test_fingerprint_js_libs_with_ecosystem():
    html = '<script src="/static/jquery-3.4.1.min.js"></script><script src="lodash-4.17.4.js">'
    techs = recon.fingerprint({}, html)
    jq = next(t for t in techs if t.name == "jquery")
    assert jq.version == "3.4.1" and jq.ecosystem == "npm"
    assert any(t.name == "lodash" and t.version == "4.17.4" for t in techs)


def test_meta_generator():
    html = '<meta name="generator" content="WordPress 5.8.1">'
    techs = recon.fingerprint({}, html)
    assert any("WordPress" in t.name and t.version == "5.8.1" for t in techs)


def test_endpoint_discovery():
    html = ('<a href="/about">a</a><script src="/app.js"></script>'
            '<form action="/login"></form>fetch("/api/v1/users")')
    ep = recon.discover_endpoints(html, "https://site.test/")
    assert any("/app.js" in s for s in ep["scripts"])
    assert "/api/v1/users" in ep["apis"]
    assert any("/about" in l or "/login" in l for l in ep["links"])


def test_discovery_filters_offsite():
    html = '<a href="https://evil.test/x">x</a><a href="/ok">ok</a>'
    ep = recon.discover_endpoints(html, "https://site.test/")
    assert not any("evil.test" in l for l in ep["links"])


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
