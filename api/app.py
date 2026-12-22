"""Flask application factory.

    python -m api.app                    # waitress on 127.0.0.1:5000
    python -m api.app --host 0.0.0.0     # expose (put TLS in front of it!)
"""
from __future__ import annotations

import argparse
import logging
import os

from flask import Flask, jsonify
from flask_cors import CORS
from werkzeug.exceptions import HTTPException

import config
from api import auth
from api.analyzer import Analyzer, InvalidURL
from api.cache import init_cache
from api.feedback import FeedbackStore
from api.limits import limiter
from api.routes import bp


def create_app(analyzer: Analyzer | None = None, feedback: FeedbackStore | None = None,
               testing: bool = False, rate_limits: bool = True) -> Flask:
    app = Flask(__name__)
    app.config.update(
        TESTING=testing,
        MAX_CONTENT_LENGTH=16 * 1024,
        JSON_SORT_KEYS=False,
        API_KEY_HASHES=auth.load_key_hashes,
    )
    if os.environ.get("TRUST_PROXY") == "1":
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    backend = init_cache(app)
    app.config["BACKEND_CACHE"] = backend
    app.config["ANALYZER"] = analyzer or Analyzer(cache=backend)
    app.config["FEEDBACK"] = feedback or FeedbackStore()

    if config.CORS_ORIGINS:
        CORS(app, origins=config.CORS_ORIGINS, methods=["GET", "POST"],
             allow_headers=["Authorization", "Content-Type"], supports_credentials=False)

    app.config["RATELIMIT_ENABLED"] = rate_limits
    app.config["RATELIMIT_STORAGE_URI"] = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    limiter.init_app(app)
    app.register_blueprint(bp)

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers.pop("Server", None)
        return resp

    @app.errorhandler(InvalidURL)
    def bad_url(exc):
        return jsonify(error=str(exc)), 400

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return jsonify(error=exc.name.lower()), exc.code

    @app.errorhandler(Exception)
    def unhandled(exc):
        app.logger.exception("unhandled error")
        return jsonify(error="internal error"), 500

    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)
    a = p.parse_args()
    if not auth.load_key_hashes():
        key = auth.create_key("default")
        print("\n  No API keys existed - created one. Put it in the extension options:\n"
              f"\n    {key}\n\n  (shown once; only its hash is stored)\n", flush=True)
    from waitress import serve

    serve(create_app(), host=a.host, port=a.port, threads=16, ident=None)


if __name__ == "__main__":
    main()
