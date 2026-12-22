import random
import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config  # noqa: E402
from ml import feature_extraction as fe  # noqa: E402

WORDS = ["news", "shop", "travel", "music", "cloud", "health", "garden", "books", "sport",
         "photo", "maps", "learn", "games", "food", "weather", "market", "studio", "craft"]
PATHS = ["about", "blog/2024/spring-sale", "products/shoes", "help/contact", "en-us/docs/start",
         "news/world", "category/tech?page=2", "u/profile", "search?q=hello", ""]
BRANDS = ["paypal", "apple", "microsoft", "netflix", "amazon", "chase", "dhl"]
TLDS = ["xyz", "top", "cfd", "icu", "live", "com", "info"]


def synthetic_df(n: int = 400, seed: int = 0) -> pd.DataFrame:
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        w = rng.choice(WORDS) + str(i)
        rows.append({"url": f"https://www.{w}.com/{rng.choice(PATHS)}", "label": 0})
    for i in range(n):
        b = rng.choice(BRANDS)
        kind = i % 4
        if kind == 0:
            u = f"http://{b}-secure-login{i}.{rng.choice(TLDS)}/verify/account?id={rng.randint(1, 10**9)}"
        elif kind == 1:
            u = f"https://{b}.com.update-{i}.{rng.choice(TLDS)}/signin"
        elif kind == 2:
            u = f"http://192.0.2.{i % 250}/{b}/login.php"
        else:
            u = f"https://x{i}.workers.dev/{b}/auth/confirm?session={rng.randint(1, 10**9)}"
        rows.append({"url": u, "label": 1})
    df = pd.DataFrame(rows)
    df["redacted"] = df.url.map(fe.redact_url)
    df["registered_domain"] = df.url.map(lambda u: fe.registered_domain(fe.hostname_of(u)))
    df["source"] = "synthetic"
    df["enriched"] = 0
    lex = pd.DataFrame([fe.lexical_features(u) for u in df.url])
    df = pd.concat([df, lex], axis=1)
    for col in fe.NETWORK_FEATURES:
        df[col] = float("nan")
    return df


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    """Point every writable path at a temp dir and clear secret env vars."""
    monkeypatch.setattr(config, "MODELS_DIR", tmp_path / "models")
    monkeypatch.setattr(config, "INSTANCE_DIR", tmp_path / "instance")
    monkeypatch.setattr(config, "RETRAINING_LOG", tmp_path / "retraining_log.json")
    monkeypatch.setattr(config, "PROCESSED_DIR", tmp_path / "processed")
    monkeypatch.delenv("PHISH_API_KEYS", raising=False)
    monkeypatch.delenv("MODEL_SIGNING_KEY", raising=False)
    return tmp_path


@pytest.fixture(scope="session")
def _trained_once(tmp_path_factory):
    """Train one quick model per session; tests get a private copy of it."""
    from ml import train

    base = tmp_path_factory.mktemp("trained")
    mp = pytest.MonkeyPatch()
    mp.setattr(config, "MODELS_DIR", base / "models")
    mp.setattr(config, "INSTANCE_DIR", base / "instance")
    mp.delenv("MODEL_SIGNING_KEY", raising=False)
    try:
        out = train.train(synthetic_df(), quick=True, promote=True)
    finally:
        mp.undo()
    return base, out


@pytest.fixture
def trained(isolated, _trained_once):
    import shutil

    base, out = _trained_once
    shutil.copytree(base / "models", config.MODELS_DIR)
    config.INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy(base / "instance" / "model_signing.key", config.INSTANCE_DIR / "model_signing.key")
    return out
