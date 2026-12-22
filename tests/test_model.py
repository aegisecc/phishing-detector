import json

import numpy as np
import pytest

import config
from ml import evaluate, model_store, retrain_pipeline
from ml import feature_extraction as fe
from tests.conftest import synthetic_df


def _proba(bundle, urls):
    import pandas as pd
    rows = [fe.extract_all(u, network=False)["features"] for u in urls]
    return evaluate.predict_proba(bundle, pd.DataFrame(rows))


def test_model_separates_phishing_from_legit(trained):
    bundle, manifest = model_store.load_current()
    assert manifest["file"] == trained["name"]
    p = _proba(bundle, ["https://www.weather77.com/news/world",
                        "http://paypal-secure-login9.xyz/verify/account?id=55"])
    assert ((0 <= p) & (p <= 1)).all()
    assert p[1] > config.RISK_THRESHOLD_HIGH > p[0]
    meta = manifest["metadata"]
    assert meta["algorithm"] in ("random_forest", "xgboost")
    assert set(meta["test_comparison"]) == {"random_forest", "xgboost"}
    assert meta["test"]["high"]["precision"] > 0.9
    assert meta["feature_importance_top"]


def test_versioned_filenames(trained):
    assert model_store.MODEL_RE.match(trained["name"])
    assert trained["name"].startswith("model_v1_")
    assert model_store.next_version() == 2


def test_tampered_model_file_is_rejected(trained):
    path = config.MODELS_DIR / trained["name"]
    data = bytearray(path.read_bytes())
    data[-10] ^= 0xFF
    path.write_bytes(bytes(data))
    with pytest.raises(model_store.ModelIntegrityError):
        model_store.load_current()


def test_tampered_manifest_is_rejected(trained):
    mpath = (config.MODELS_DIR / trained["name"]).with_suffix(".json")
    doc = json.loads(mpath.read_text())
    doc["payload"]["metadata"]["algorithm"] = "evil"
    mpath.write_text(json.dumps(doc))
    with pytest.raises(model_store.ModelIntegrityError):
        model_store.load_current()


def test_forged_pointer_and_traversal_rejected(trained):
    ptr = config.MODELS_DIR / "current.json"
    doc = json.loads(ptr.read_text())
    doc["payload"]["file"] = "../../evil.joblib"
    ptr.write_text(json.dumps(doc))
    with pytest.raises(model_store.ModelIntegrityError):
        model_store.load_current()
    with pytest.raises(model_store.ModelIntegrityError):
        model_store.load("../x.joblib")


def test_wrong_signing_key_rejected(trained, monkeypatch):
    monkeypatch.setenv("MODEL_SIGNING_KEY", "00" * 32)
    with pytest.raises(model_store.ModelIntegrityError):
        model_store.load_current()


def test_split_is_deterministic_and_grouped():
    df = synthetic_df(200)
    a, b = evaluate.split_frame(df), evaluate.split_frame(df)
    for k in a:
        assert a[k].index.equals(b[k].index)
    domains = [set(a[k].registered_domain) for k in ("train", "val", "test")]
    assert not (domains[0] & domains[1]) and not (domains[0] & domains[2]) and not (domains[1] & domains[2])


def test_deploy_gate():
    prod = {"high": {"precision": 0.97, "f1": 0.90}}
    assert evaluate.should_deploy({"high": {"precision": 0.97, "f1": 0.90}}, prod)[0]
    assert not evaluate.should_deploy({"high": {"precision": 0.96, "f1": 0.95}}, prod)[0]
    assert not evaluate.should_deploy({"high": {"precision": 0.98, "f1": 0.80}}, prod)[0]
    assert evaluate.should_deploy({"high": {"precision": 0.5, "f1": 0.5}}, None)[0]


def test_metrics_shape():
    y = np.array([0, 0, 1, 1])
    m = evaluate.metrics(y, np.array([0.1, 0.7, 0.8, 0.2]), 0.6)
    assert m["confusion"] == {"tn": 1, "fp": 1, "fn": 1, "tp": 1}
    assert m["precision"] == 0.5 and m["false_positive_rate"] == 0.5


def test_retrain_skips_below_threshold(isolated):
    entry = retrain_pipeline.run_cycle(fetch=lambda: 3)
    assert entry["status"] == "skipped"
    log = json.loads(config.RETRAINING_LOG.read_text())
    assert log[-1]["status"] == "skipped" and "finished_at" in log[-1]


def test_retrain_deploys_then_gates(trained, monkeypatch):
    from ml import dataset

    monkeypatch.setattr(dataset, "build", lambda enrich=0: synthetic_df(400, seed=1))
    from ml import train as train_mod
    real_train = train_mod.train
    monkeypatch.setattr(train_mod, "train", lambda df, promote=False: real_train(df, quick=True, promote=promote))
    entry = retrain_pipeline.run_cycle(force=True, fetch=lambda: 0)
    assert entry["status"] in ("deployed", "rejected")
    assert entry["production_model"] == trained["name"]
    if entry["status"] == "deployed":
        assert model_store.current_name() == entry["candidate_model"]
    else:
        assert model_store.current_name() == trained["name"]


def test_retrain_failure_is_logged_and_keeps_production(trained):
    def boom():
        raise RuntimeError("feed down")
    entry = retrain_pipeline.run_cycle(fetch=boom)
    assert entry["status"] == "failed" and "feed down" in entry["error"]
    assert model_store.current_name() == trained["name"]
