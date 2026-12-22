"""Shared Flask-Limiter instance (limits read config at request time)."""
from flask_limiter import Limiter

import config
from api.auth import rate_limit_key

limiter = Limiter(key_func=rate_limit_key, headers_enabled=True)


def api_limit() -> str:
    return config.API_RATE_LIMIT


def feedback_limit() -> str:
    return config.FEEDBACK_RATE_LIMIT
