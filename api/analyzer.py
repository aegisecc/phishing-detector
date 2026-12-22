"""Orchestrates feature extraction + prediction and builds the API response."""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import math
import threading
from typing import Any
from urllib.parse import urlsplit

import pandas as pd

import config
from ml import dataset, model_store
from ml import feature_extraction as fe

log = logging.getLogger("analyzer")


class InvalidURL(ValueError):
    pass


def url_fingerprint(url: str) -> str:
    """Logs and caches only ever see this, never the URL."""
    return hashlib.sha256(url.encode()).hexdigest()[:16]


def validate_url(raw: Any) -> str:
    if not isinstance(raw, str):
        raise InvalidURL("url must be a string")
    url = raw.strip()
    if not url or len(url) > config.MAX_URL_LENGTH:
        raise InvalidURL(f"url must be 1-{config.MAX_URL_LENGTH} characters")
    if any(ord(c) < 0x20 or c == "\x7f" for c in url):
        raise InvalidURL("url contains control characters")
    url = fe.normalize_url(url)
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise InvalidURL("only http and https URLs are analyzed")
    try:
        parts.port
    except ValueError as exc:
        raise InvalidURL("invalid port") from exc
    host = fe.hostname_of(url)
    if not host:
        raise InvalidURL("url has no host")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            raise InvalidURL("private/internal addresses are not analyzed")
    else:
        if "." not in host or host.endswith((".local", ".internal", ".lan", ".home.arpa", ".localhost")):
            raise InvalidURL("internal hostnames are not analyzed")
    return url


def _clean(v: float) -> float | int | None:
    if v is None or (isinstance(v, float) and math.isnan(v)):
        return None
    if isinstance(v, float) and v.is_integer():
        return int(v)
    return round(v, 4) if isinstance(v, float) else v


def risk_factors(f: dict[str, float], popular: bool) -> list[str]:
    def val(k):
        v = f.get(k)
        return None if v is None or (isinstance(v, float) and math.isnan(v)) else v

    out: list[str] = []
    age = val("domain_age_days")
    if age is not None and age < 30:
        out.append(f"Very new domain ({int(age)} days)")
    elif age is not None and age < 180:
        out.append(f"Young domain ({int(age)} days)")
    if val("content_has_login_form") == 1 and not popular:
        out.append("Login form detected")
    if val("content_form_action_external") == 1:
        out.append("Form submits data to a different domain")
    if val("ssl_cert_valid") == 0:
        out.append("Invalid or missing TLS certificate")
    if val("ssl_is_self_signed") == 1:
        out.append("Self-signed certificate")
    exp = val("ssl_days_until_expiry")
    if exp is not None and 0 <= exp < 15:
        out.append("SSL expires soon")
    if val("has_ip"):
        out.append("Uses an IP address instead of a domain name")
    if val("is_shortener"):
        out.append("URL shortener hides the real destination")
    if val("has_at_symbol"):
        out.append("'@' in URL can disguise the real host")
    if val("has_punycode"):
        out.append("Internationalized (punycode) domain - possible look-alike")
    if val("brand_not_in_domain"):
        out.append("Brand name appears outside the registered domain")
    if val("tld_suspicious"):
        out.append("High-abuse top-level domain")
    if val("is_free_hosting"):
        out.append("Hosted on a free / user-content platform")
    if (val("subdomain_depth") or 0) >= 3:
        out.append("Deeply nested subdomains")
    if (val("suspicious_word_count") or 0) >= 2:
        out.append("Contains phishing keywords (login, verify, secure, ...)")
    if val("has_embedded_url"):
        out.append("Another URL is embedded in the link")
    if (val("content_redirect_count") or 0) >= 2:
        out.append(f"Multiple redirects ({int(val('content_redirect_count'))})")
    if val("content_final_domain_differs") == 1:
        out.append("Redirects to a different domain")
    if val("dns_record_exists") == 0:
        out.append("Domain does not resolve in DNS")
    if val("has_nonstandard_port"):
        out.append("Non-standard port")
    return out


class Analyzer:
    def __init__(self, models_dir=None, popular_domains: set[str] | None = None, cache=None,
                 network: bool = True):
        self.models_dir = models_dir
        self.network = network
        self.cache = cache
        self._lock = threading.Lock()
        self._bundle: dict | None = None
        self._manifest: dict | None = None
        self.popular = popular_domains if popular_domains is not None else self._load_popular()
        self.reload()

    @staticmethod
    def _load_popular() -> set[str]:
        try:
            return set(dataset.tranco_domains(config.POPULAR_DOMAIN_TOP_N))
        except (OSError, KeyError, ValueError):
            log.warning("Tranco list not found; popular-domain cap disabled")
            return set()

    def reload(self) -> None:
        bundle, manifest = model_store.load_current(self.models_dir)
        with self._lock:
            self._bundle, self._manifest = bundle, manifest
        log.info("loaded model %s", manifest["file"])

    def maybe_reload(self) -> None:
        """Pick up a model promoted by the retraining pipeline (signature re-verified)."""
        try:
            name = model_store.current_name(self.models_dir)
        except model_store.ModelIntegrityError:
            log.error("current.json signature invalid; keeping loaded model")
            return
        if name and self._manifest and name != self._manifest["file"]:
            self.reload()

    @property
    def manifest(self) -> dict:
        return self._manifest or {}

    def model_info(self) -> dict:
        m = self.manifest
        meta = m.get("metadata", {})
        return {
            "version": m.get("version"), "file": m.get("file"), "algorithm": meta.get("algorithm"),
            "trained_at": meta.get("trained_at"), "dataset": meta.get("dataset"),
            "metrics": {"test": meta.get("test", {}).get("high"),
                        "test_medium_threshold": meta.get("test", {}).get("medium")},
            "thresholds": meta.get("thresholds"),
            "top_features": [f["feature"] for f in meta.get("feature_importance_top", [])[:10]],
        }

    def analyze(self, raw_url: Any) -> dict:
        url = validate_url(raw_url)
        redacted = fe.redact_url(url)
        extracted = fe.extract_all(redacted, network=self.network, cache=self.cache)
        with self._lock:
            bundle = self._bundle
        X = pd.DataFrame([extracted["features"]])[bundle["feature_names"]].astype(float)
        score = float(bundle["estimator"].predict_proba(X)[0, 1])
        reg = extracted["registered_domain"]
        popular = reg in self.popular
        if popular:
            score = min(score, config.POPULAR_DOMAIN_SCORE_CAP)

        if score >= config.RISK_THRESHOLD_HIGH:
            classification = "phishing"
            recommendation = "Do not proceed - high phishing risk"
        elif score >= config.RISK_THRESHOLD_MEDIUM:
            classification = "suspicious"
            recommendation = "Be careful - do not enter passwords or payment details"
        else:
            classification = "legitimate"
            recommendation = "No significant phishing indicators"

        groups = extracted["groups"]
        net_keys = [k for k in fe.NETWORK_FEATURES]
        coverage = sum(not math.isnan(extracted["features"][k]) for k in net_keys) / len(net_keys)
        margin = min(abs(score - config.RISK_THRESHOLD_HIGH), abs(score - config.RISK_THRESHOLD_MEDIUM))
        if margin >= 0.25 and coverage >= 0.5:
            confidence = "high"
        elif margin >= 0.1:
            confidence = "medium"
        else:
            confidence = "low"

        factors = risk_factors(extracted["features"], popular)
        if popular:
            factors.insert(0, f"Popular domain (Tranco top {config.POPULAR_DOMAIN_TOP_N})")
        log.info("analyze %s score=%.3f class=%s", url_fingerprint(redacted), score, classification)
        return {
            "url": redacted,
            "hostname": extracted["hostname"],
            "registered_domain": reg,
            "risk_score": round(score, 4),
            "classification": classification,
            "confidence": confidence,
            "features": {name: {k: _clean(v) for k, v in grp.items()} for name, grp in groups.items()},
            "ssl_details": extracted["details"].get("ssl") or None,
            "risk_factors": factors,
            "recommendation": recommendation,
            "partial": extracted["details"].get("timed_out", []),
            "model_version": self.manifest.get("version"),
        }
