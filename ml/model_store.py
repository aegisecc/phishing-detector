"""Versioned, HMAC-signed model storage.

joblib files are pickles: loading an attacker-modified one is remote code
execution. Every saved model therefore gets a manifest
(``model_vN_YYYYMMDD.json``) holding its SHA-256 and metadata, authenticated
with HMAC-SHA256 under a local signing key. ``current.json`` (the production
pointer) is signed the same way. Nothing is unpickled unless both signatures
and the hash verify.

The key comes from ``MODEL_SIGNING_KEY`` (hex) or is generated once into
``instance/model_signing.key``.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any

import joblib

import config

MODEL_RE = re.compile(r"^model_v(\d+)_(\d{8})\.joblib$")


class ModelIntegrityError(Exception):
    pass


def _key_path() -> Path:
    return config.INSTANCE_DIR / "model_signing.key"


def signing_key() -> bytes:
    env = os.environ.get("MODEL_SIGNING_KEY")
    if env:
        return bytes.fromhex(env)
    path = _key_path()
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_hex(32))
    return bytes.fromhex(path.read_text().strip())


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def _sign(payload: dict) -> str:
    return hmac.new(signing_key(), _canonical(payload), hashlib.sha256).hexdigest()


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_signed(path: Path, payload: dict) -> None:
    doc = {"payload": payload, "hmac": _sign(payload)}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=2, default=str))
    tmp.replace(path)


def _read_signed(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text())
        payload, mac = doc["payload"], doc["hmac"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ModelIntegrityError(f"unreadable manifest {path.name}") from exc
    if not hmac.compare_digest(_sign(payload), str(mac)):
        raise ModelIntegrityError(f"bad signature on {path.name}")
    return payload


def next_version(models_dir: Path | None = None) -> int:
    models_dir = models_dir or config.MODELS_DIR
    versions = [int(m.group(1)) for p in models_dir.glob("model_v*.joblib")
                if (m := MODEL_RE.match(p.name))]
    return max(versions, default=0) + 1


def save_model(bundle: dict, metadata: dict, models_dir: Path | None = None) -> str:
    models_dir = models_dir or config.MODELS_DIR
    models_dir.mkdir(parents=True, exist_ok=True)
    version = next_version(models_dir)
    name = f"model_v{version}_{dt.date.today():%Y%m%d}.joblib"
    path = models_dir / name
    joblib.dump(bundle, path, compress=3)
    payload = {"file": name, "version": version, "sha256": _sha256(path),
               "saved_at": dt.datetime.now(dt.timezone.utc).isoformat(), "metadata": metadata}
    _write_signed(path.with_suffix(".json"), payload)
    return name


def promote(name: str, models_dir: Path | None = None) -> None:
    models_dir = models_dir or config.MODELS_DIR
    if not MODEL_RE.match(name):
        raise ModelIntegrityError("invalid model name")
    _verify(name, models_dir)
    _write_signed(models_dir / "current.json", {
        "file": name, "promoted_at": dt.datetime.now(dt.timezone.utc).isoformat()})


def _verify(name: str, models_dir: Path) -> dict:
    if not MODEL_RE.match(name):
        raise ModelIntegrityError("invalid model name")
    path = models_dir / name
    manifest = _read_signed(path.with_suffix(".json"))
    if manifest.get("file") != name:
        raise ModelIntegrityError("manifest/file mismatch")
    if not path.exists() or not hmac.compare_digest(_sha256(path), manifest["sha256"]):
        raise ModelIntegrityError(f"hash mismatch for {name}")
    return manifest


def load(name: str, models_dir: Path | None = None) -> tuple[dict, dict]:
    models_dir = models_dir or config.MODELS_DIR
    manifest = _verify(name, models_dir)
    return joblib.load(models_dir / name), manifest


def current_name(models_dir: Path | None = None) -> str | None:
    models_dir = models_dir or config.MODELS_DIR
    pointer = models_dir / "current.json"
    if not pointer.exists():
        return None
    return _read_signed(pointer)["file"]


def load_current(models_dir: Path | None = None) -> tuple[dict, dict]:
    models_dir = models_dir or config.MODELS_DIR
    name = current_name(models_dir)
    if not name:
        raise FileNotFoundError("no production model; run `python -m ml.train`")
    return load(name, models_dir)
