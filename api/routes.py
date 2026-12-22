"""API route handlers."""
from __future__ import annotations

from flask import Blueprint, current_app, g, jsonify, request

import config
from api.analyzer import InvalidURL, url_fingerprint, validate_url
from api.auth import require_api_key
from api.feedback import LABELS, FeedbackFull
from api.limits import api_limit, feedback_limit, limiter
from ml import feature_extraction as fe

bp = Blueprint("api", __name__)
limiter.limit(api_limit)(bp)


def _json_body() -> dict:
    if not request.is_json:
        raise InvalidURL("Content-Type must be application/json")
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise InvalidURL("body must be a JSON object")
    return body


@bp.get("/health")
def health():
    analyzer = current_app.config["ANALYZER"]
    return jsonify(status="ok", model_version=analyzer.manifest.get("version"))


@bp.get("/model/info")
@require_api_key
def model_info():
    return jsonify(current_app.config["ANALYZER"].model_info())


@bp.post("/analyze")
@require_api_key
def analyze():
    analyzer = current_app.config["ANALYZER"]
    cache = current_app.config["BACKEND_CACHE"]
    analyzer.maybe_reload()
    url = validate_url(_json_body().get("url"))
    key = "analysis:" + url_fingerprint(fe.redact_url(url))
    hit = cache.get(key)
    if hit is not None and hit.get("model_version") == analyzer.manifest.get("version"):
        return jsonify(hit | {"cached": True})
    result = analyzer.analyze(url)
    if not result["partial"]:  # don't pin an incomplete answer for 15 minutes
        cache.set(key, result, timeout=config.ANALYSIS_CACHE_TTL)
    return jsonify(result | {"cached": False})


@bp.post("/feedback")
@limiter.limit(feedback_limit, override_defaults=False)
@require_api_key
def feedback():
    body = _json_body()
    url = validate_url(body.get("url"))
    label = body.get("label")
    if label not in LABELS:
        raise InvalidURL(f"label must be one of {list(LABELS)}")
    comment = body.get("comment")
    if comment is not None and (not isinstance(comment, str) or len(comment) > 500):
        raise InvalidURL("comment must be a string of at most 500 characters")
    score = body.get("predicted_score")
    if score is not None and not (isinstance(score, (int, float)) and 0 <= score <= 1):
        raise InvalidURL("predicted_score must be a number in [0, 1]")
    redacted = fe.redact_url(url)
    try:
        created = current_app.config["FEEDBACK"].add(
            redacted, fe.registered_domain(fe.hostname_of(redacted)), label, g.client,
            predicted_score=score, comment=comment)
    except FeedbackFull:
        return jsonify(error="feedback queue full, try later"), 503
    return jsonify(status="queued for review" if created else "duplicate"), 202
