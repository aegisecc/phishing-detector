import pytest

import config
from api import auth
from api.analyzer import Analyzer
from api.app import create_app
from api.feedback import FeedbackStore


@pytest.fixture
def key(isolated):
    return auth.create_key("test")


@pytest.fixture
def make_client(trained, key, isolated):
    def factory(rate_limits=False, popular=None):
        analyzer = Analyzer(network=False, popular_domains=popular or set())
        app = create_app(analyzer=analyzer, feedback=FeedbackStore(isolated / "fb.db"),
                         testing=True, rate_limits=rate_limits)
        return app.test_client()
    return factory


@pytest.fixture
def client(make_client):
    return make_client()


def H(key):
    return {"Authorization": f"Bearer {key}"}


def test_health_is_public(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json["status"] == "ok" and r.json["model_version"] == 1


def test_security_headers(client):
    r = client.get("/health")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["Cache-Control"] == "no-store"
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]
    assert "Access-Control-Allow-Origin" not in r.headers


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic x"}])
def test_auth_required(client, headers):
    assert client.post("/analyze", json={"url": "https://a.com"}, headers=headers).status_code == 401
    assert client.get("/model/info", headers=headers).status_code == 401
    assert client.post("/feedback", json={}, headers=headers).status_code == 401


def test_only_key_hash_is_stored(key, isolated):
    stored = (config.INSTANCE_DIR / "api_keys.json").read_text()
    assert key not in stored


def test_analyze_response_schema(client, key):
    r = client.post("/analyze", headers=H(key),
                    json={"url": "http://paypal-secure-login3.xyz/verify/account?id=SECRET999"})
    assert r.status_code == 200
    d = r.json
    assert set(d) >= {"url", "risk_score", "classification", "confidence", "features",
                      "risk_factors", "recommendation"}
    assert 0 <= d["risk_score"] <= 1
    assert d["classification"] == "phishing"
    assert set(d["features"]) == {"lexical", "dns", "whois", "ssl", "content"}
    assert d["features"]["lexical"]["url_length"] > 10
    assert "SECRET999" not in r.get_data(as_text=True)  # query secrets never echoed
    assert any("keyword" in f or "abuse" in f for f in d["risk_factors"])


def test_analyze_legit_and_cache(client, key):
    body = {"url": "https://www.garden12.com/blog/2024/spring-sale"}
    a = client.post("/analyze", headers=H(key), json=body).json
    b = client.post("/analyze", headers=H(key), json=body).json
    assert a["classification"] == "legitimate"
    assert a["cached"] is False and b["cached"] is True


def test_popular_domain_cap(make_client, key):
    c = make_client(popular={"paypal-secure-login3.xyz"})
    d = c.post("/analyze", headers=H(key), json={"url": "http://paypal-secure-login3.xyz/verify"}).json
    assert d["risk_score"] <= config.POPULAR_DOMAIN_SCORE_CAP
    assert d["risk_factors"][0].startswith("Popular domain")


@pytest.mark.parametrize("body", [
    {"url": "ftp://example.com/"}, {"url": "javascript:alert(1)"}, {"url": "http://127.0.0.1/admin"},
    {"url": "http://10.0.0.5/"}, {"url": "http://intranet/"}, {"url": "http://printer.local/"},
    {"url": 123}, {"url": ["x"]}, {}, {"url": "https://a.com/" + "x" * 3000},
    {"url": "https://a.com/\r\nInjected: 1"}, {"url": "http://a.com:99999/"},
])
def test_analyze_rejects_bad_input(client, key, body):
    r = client.post("/analyze", headers=H(key), json=body)
    assert r.status_code == 400, body
    assert "error" in r.json


def test_non_json_and_oversized(client, key):
    assert client.post("/analyze", headers=H(key), data="url=x").status_code == 400
    big = {"url": "https://a.com", "pad": "x" * 20000}
    assert client.post("/analyze", headers=H(key), json=big).status_code == 413


def test_model_info(client, key):
    d = client.get("/model/info", headers=H(key)).json
    assert d["version"] == 1 and d["metrics"]["test"]["precision"] > 0
    assert d["trained_at"] and d["algorithm"]


def test_feedback_is_quarantined(client, key, isolated):
    body = {"url": "https://ok.example.com/x?t=SECRET", "label": "legitimate", "predicted_score": 0.7}
    r = client.post("/feedback", headers=H(key), json=body)
    assert r.status_code == 202 and r.json["status"] == "queued for review"
    assert client.post("/feedback", headers=H(key), json=body).json["status"] == "duplicate"
    store = FeedbackStore(isolated / "fb.db")
    pending = store.pending()
    assert len(pending) == 1 and "SECRET" not in pending[0]["url"]
    assert store.approved() == []
    store.set_status([pending[0]["id"]], "approved")
    assert len(store.approved()) == 1


@pytest.mark.parametrize("body", [
    {"url": "https://a.com", "label": "maybe"},
    {"url": "https://a.com", "label": "phishing", "comment": "x" * 501},
    {"url": "https://a.com", "label": "phishing", "predicted_score": 5},
])
def test_feedback_validation(client, key, body):
    assert client.post("/feedback", headers=H(key), json=body).status_code == 400


def test_rate_limit(make_client, key, monkeypatch):
    monkeypatch.setattr(config, "API_RATE_LIMIT", "3 per minute")
    monkeypatch.setattr(config, "FEEDBACK_RATE_LIMIT", "2 per minute")
    c = make_client(rate_limits=True)
    codes = [c.post("/analyze", headers=H(key), json={"url": "https://a.com"}).status_code
             for _ in range(5)]
    assert codes[:3] == [200, 200, 200] and codes[3] == 429
    fb = [c.post("/feedback", headers=H(key),
                 json={"url": f"https://a{i}.com", "label": "phishing"}).status_code for i in range(3)]
    assert fb[-1] == 429


def test_env_keys(monkeypatch, make_client):
    monkeypatch.setenv("PHISH_API_KEYS", "envkey_1234567890")
    c = make_client()
    assert c.get("/model/info", headers=H("envkey_1234567890")).status_code == 200


def test_rotating_fake_keys_does_not_dodge_rate_limit(make_client, monkeypatch, caplog):
    monkeypatch.setattr(config, "API_RATE_LIMIT", "3 per minute")
    c = make_client(rate_limits=True)
    with caplog.at_level("WARNING"):
        codes = [c.get("/model/info", headers=H(f"random-{i}")).status_code for i in range(5)]
    assert codes == [401, 401, 401, 429, 429]
    assert "rejected API key" in caplog.text and "random-0" not in caplog.text
