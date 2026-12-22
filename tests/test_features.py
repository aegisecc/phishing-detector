import http.server
import json
import math
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

from ml import feature_extraction as fe
from ml import netsafe

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------- redaction
def test_redaction_preserves_shape_and_drops_secrets():
    url = "https://alice:hunter2@Example.com/reset/a?token=AbC123xyz&email=bob%40mail.com#frag"
    red = fe.redact_url(url)
    assert "hunter2" not in red and "AbC123xyz" not in red and "bob" not in red
    assert "#" not in red
    assert red.startswith("https://aaaaa:aaaaaa0@example.com/reset/a?")
    assert red.endswith("?aaaaa=aaa000aaa&aaaaa=aaa%00aaaa.aaa")
    assert fe.redact_url(red) == red  # idempotent
    assert fe.lexical_features(url) == fe.lexical_features(red)


def test_redaction_matches_extension_js():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    urls = ["https://u:p@ex.com/a/b?x=Ab1&y=%2F%3D#h", "http://xn--pple-43d.com/?q=été1",
            "https://ex.com/", "https://ex.com/?", "https://ex.com:8443/p?a=1&a=2"]
    script = (f"import('{(ROOT / 'extension' / 'shared.js').as_uri()}').then(m => "
              f"console.log(JSON.stringify({json.dumps(urls)}.map(m.redactUrl))))")
    out = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True,
                         text=True, timeout=30, check=True).stdout
    js = json.loads(out)
    py = [fe.redact_url(u) for u in urls]
    # JS URL() normalises the host to lowercase / punycode; compare lexical features,
    # which is what actually matters for train/serve parity.
    for j, p in zip(js, py):
        assert fe.lexical_features(j) == fe.lexical_features(p), (j, p)


# ------------------------------------------------------------------ lexical
@pytest.mark.parametrize("url,feature,expected", [
    ("http://192.168.0.1/login", "has_ip", 1),
    ("https://example.com/", "has_ip", 0),
    ("https://bit.ly/abc", "is_shortener", 1),
    ("https://xn--pple-43d.com/", "has_punycode", 1),
    ("https://paypal.com.secure-check.xyz/signin", "brand_not_in_domain", 1),
    ("https://www.paypal.com/signin", "brand_not_in_domain", 0),
    ("https://evil.workers.dev/x", "is_free_hosting", 1),
    ("https://a.b.c.example.co.uk/", "subdomain_depth", 3),
    ("https://example.xyz/", "tld_suspicious", 1),
    ("https://example.com/", "tld_suspicious", 0),
    ("https://user@example.com/", "has_at_symbol", 1),
    ("https://example.com:8443/", "has_nonstandard_port", 1),
    ("https://ex.com/r?u=https%3A%2F%2Fevil.com", "has_embedded_url", 1),
    ("https://ex.com/a/b/c", "path_depth", 3),
])
def test_lexical_features(url, feature, expected):
    assert fe.lexical_features(url)[feature] == expected


def test_feature_vector_complete_and_offline_nan():
    res = fe.extract_all("https://example.com/login", network=False)
    assert list(res["features"]) == fe.FEATURE_NAMES
    assert all(math.isnan(res["features"][k]) for k in fe.NETWORK_FEATURES)
    assert res["registered_domain"] == "example.com"


def test_registered_domain_uses_private_suffixes():
    assert fe.registered_domain("phish.github.io") == "phish.github.io"
    assert fe.registered_domain("a.b.example.co.uk") == "example.co.uk"


# --------------------------------------------------------------- SSRF guard
@pytest.mark.parametrize("ip,public", [
    ("8.8.8.8", True), ("127.0.0.1", False), ("10.1.2.3", False), ("169.254.169.254", False),
    ("192.168.1.1", False), ("100.64.0.1", False), ("::1", False), ("::ffff:127.0.0.1", False),
    ("fd00::1", False), ("0.0.0.0", False), ("224.0.0.1", False), ("2606:4700::1111", True),
])
def test_is_public_ip(ip, public):
    assert netsafe.is_public_ip(ip) is public


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.com/", "gopher://x/",
                                 "http://example.com:8080/", "https://example.com:22/"])
def test_check_url_rejects(url):
    with pytest.raises(netsafe.BlockedDestination):
        netsafe.check_url(url)


def test_safe_get_blocks_loopback_and_localhost():
    for url in ("http://127.0.0.1/", "http://localhost/", "http://[::1]/"):
        with pytest.raises(netsafe.BlockedDestination):
            netsafe.safe_get(url)


class _Redirector(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(302)
        self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
        self.end_headers()

    def log_message(self, *a):
        pass


def test_redirect_to_metadata_endpoint_is_blocked(monkeypatch):
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Redirector)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    real = netsafe.resolve_public

    def fake_resolve(host, p):
        if host == "public.test":  # pretend this name is a public site
            return ["127.0.0.1"]
        return real(host, p)

    monkeypatch.setattr(netsafe, "resolve_public", fake_resolve)
    monkeypatch.setitem(netsafe.ALLOWED_PORTS, "http", port)
    try:
        with pytest.raises(netsafe.BlockedDestination):
            netsafe.safe_get(f"http://public.test:{port}/")
    finally:
        srv.shutdown()


# ----------------------------------------------------------------- content
def test_content_features_parse_login_form(monkeypatch):
    html = b"""<html><head><title>PayPal - Verify your account</title>
      <link rel="icon" href="https://cdn.other.net/favicon.ico"></head><body>
      <form action="https://collector.evil.ru/post.php"><input type="password" name="p"></form>
      <a href="https://other.net/a">x</a><a href="/local">y</a></body></html>"""

    def fake_get(url, timeout=None):
        return netsafe.FetchResult("https://login.example.com/x", 200, html,
                                   ["https://login.example.com/x"], "text/html")

    monkeypatch.setattr(netsafe, "safe_get", fake_get)
    out = fe.content_features("https://example.com/")
    assert out["content_has_login_form"] == 1
    assert out["content_form_action_external"] == 1
    assert out["content_favicon_mismatch"] == 1
    assert out["content_external_links"] == 1
    assert out["content_external_link_ratio"] == 0.5
    assert out["content_redirect_count"] == 1
    assert out["content_final_domain_differs"] == 0
    assert out["content_title_suspicious_words"] >= 2


def test_content_fetch_never_sends_query_secrets(monkeypatch):
    seen = []

    def fake_get(url, timeout=None):
        seen.append(url)
        raise netsafe.BlockedDestination("stop")

    monkeypatch.setattr(netsafe, "safe_get", fake_get)
    fe.content_features("https://example.com/magic?token=SECRET123")
    assert seen and "SECRET123" not in seen[0]
