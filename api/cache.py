"""Caching configuration (Flask-Caching).

One SimpleCache backend holds both DNS/WHOIS/SSL lookups (per host, 1 h) and
full analysis results (per redacted-URL fingerprint, 15 min). Set
CACHE_TYPE=RedisCache + CACHE_REDIS_URL to share it between workers.
"""
from __future__ import annotations

import os

from flask import Flask
from flask_caching import Cache

import config

cache = Cache()


def init_cache(app: Flask):
    cache.init_app(app, config={
        "CACHE_TYPE": os.environ.get("CACHE_TYPE", "SimpleCache"),
        "CACHE_DEFAULT_TIMEOUT": config.DNS_CACHE_TTL,
        "CACHE_THRESHOLD": 20000,
        "CACHE_REDIS_URL": os.environ.get("CACHE_REDIS_URL"),
    })
    # The raw backend is thread-safe and usable outside the request context,
    # which the feature-extraction worker threads need.
    return app.extensions["cache"][cache]
