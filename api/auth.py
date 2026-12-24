"""API-key authentication.

Keys are random 256-bit tokens. Only their SHA-256 hashes are stored
(``instance/api_keys.json``) so a leaked config does not leak usable keys.
Keys may also be supplied via ``PHISH_API_KEYS`` (comma-separated plaintext,
for containers / CI).

    python -m api.auth create [--name laptop]   # prints a new key once
    python -m api.auth list
    python -m api.auth revoke <name>
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import secrets
from functools import wraps
from pathlib import Path

from flask import g, jsonify, request

import config

log = logging.getLogger(__name__)


def _keys_file() -> Path:
    return config.INSTANCE_DIR / "api_keys.json"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def load_key_hashes() -> dict[str, str]:
    """name -> sha256(key)."""
    out: dict[str, str] = {}
    env = os.environ.get("PHISH_API_KEYS", "")
    for i, k in enumerate(t.strip() for t in env.split(",")):
        if k:
            out[f"env{i}"] = _hash(k)
    try:
        doc = json.loads(_keys_file().read_text())
        for name, meta in doc.items():
            out[name] = meta["sha256"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return out


def create_key(name: str) -> str:
    path = _keys_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError):
        doc = {}
    if name in doc:
        raise ValueError(f"key {name!r} exists")
    token = "pd_" + secrets.token_urlsafe(32)
    doc[name] = {"sha256": _hash(token), "created_at": dt.datetime.now(dt.timezone.utc).isoformat()}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    return token


def revoke_key(name: str) -> bool:
    path = _keys_file()
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError):
        return False
    if doc.pop(name, None) is None:
        return False
    path.write_text(json.dumps(doc, indent=2))
    return True


def identify(token: str | None, hashes: dict[str, str]) -> str | None:
    if not token or len(token) > 200:
        return None
    digest = _hash(token)
    match = None
    for name, h in hashes.items():  # constant-time compare against every key
        if hmac.compare_digest(digest, h):
            match = name
    return match


def bearer_token() -> str | None:
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header[7:].strip()
    return None


def require_api_key(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        from flask import current_app

        name = identify(bearer_token(), current_app.config["API_KEY_HASHES"]())
        if not name:
            log.warning("rejected API key from %s on %s", request.remote_addr, request.path)
            resp = jsonify(error="unauthorized")
            resp.status_code = 401
            resp.headers["WWW-Authenticate"] = 'Bearer realm="phish-detector"'
            return resp
        g.client = name
        return fn(*args, **kwargs)

    return wrapper


def rate_limit_key() -> str:
    """Rate-limit per *valid* API key, else per IP.

    An unknown token must not get its own bucket, or sending a new random token with every
    request would sidestep the limit.
    """
    from flask import current_app

    name = identify(bearer_token(), current_app.config["API_KEY_HASHES"]())
    if name:
        return "k:" + name
    return "ip:" + (request.remote_addr or "unknown")


def main() -> None:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("--name", default="default")
    sub.add_parser("list")
    r = sub.add_parser("revoke")
    r.add_argument("name")
    a = p.parse_args()
    if a.cmd == "create":
        print(create_key(a.name))
    elif a.cmd == "list":
        for name in load_key_hashes():
            print(name)
    else:
        print("revoked" if revoke_key(a.name) else "not found")


if __name__ == "__main__":
    main()
