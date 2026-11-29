"""Web passive-analyzer tests (no network)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.web import passive


def test_js_endpoint_extraction():
    js = '''const a = fetch("/api/v1/users");
            axios.get("/api/v1/orders/123");
            var img = "/static/logo.png";  // asset, should be dropped
            const u = "https://api.example.com/graphql";'''
    eps = passive.extract_js_endpoints(js)
    assert "/api/v1/users" in eps
    assert "/api/v1/orders/123" in eps
    assert "https://api.example.com/graphql" in eps
    assert not any(e.endswith(".png") for e in eps)


def test_cors_wildcard_credentials():
    issues = passive.analyze_cors(
        {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"})
    assert any(i["cwe"] == "CWE-942" and i["severity"] == "high" for i in issues)


def test_cors_reflected_origin():
    issues = passive.analyze_cors(
        {"Access-Control-Allow-Origin": "https://evil.com",
         "Access-Control-Allow-Credentials": "true"}, request_origin="https://evil.com")
    assert any("reflected" in i["detail"] for i in issues)


def test_jwt_alg_none():
    # header {"alg":"none","typ":"JWT"} . payload {"sub":"1"} . (no sig)
    import base64, json
    def b64(o): return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    tok = f"{b64({'alg':'none','typ':'JWT'})}.{b64({'sub':'1'})}."
    issues = passive.analyze_jwt(tok)
    assert any(i["cwe"] == "CWE-347" and i["severity"] == "high" for i in issues)


def test_jwt_missing_exp():
    import base64, json
    def b64(o): return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    tok = f"{b64({'alg':'HS256'})}.{b64({'sub':'1'})}.sig"
    issues = passive.analyze_jwt(tok)
    assert any(i["cwe"] == "CWE-613" for i in issues)


def test_security_headers_missing():
    issues = passive.analyze_security_headers({"server": "nginx"})
    cwes = {i["cwe"] for i in issues}
    assert "CWE-1021" in cwes  # missing CSP


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("PASS", name)
    print("OK")
