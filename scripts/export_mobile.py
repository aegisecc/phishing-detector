"""Export an on-device model + assets + parity vectors for the Android app.

    python scripts/export_mobile.py

Writes
  android/app/src/main/assets/model.json     compact XGBoost trees + isotonic calibrators
  android/app/src/main/assets/psl.txt        public suffix list exactly as tldextract parses it
  android/app/src/main/assets/popular.txt    Tranco top-N registered domains (score cap)
  android/app/src/test/resources/*.json      Python-computed expectations for Kotlin tests

The mobile model is a smaller XGBoost (depth 6) than the server's Random Forest so it fits
in a few MB. It uses the same features, the same grouped split and the same calibration,
and its metrics are measured and stored in model.json.
"""
from __future__ import annotations

import json
import math
import random
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import tldextract
from sklearn.calibration import CalibratedClassifierCV
from sklearn.frozen import FrozenEstimator
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config  # noqa: E402
from ml import dataset, evaluate  # noqa: E402
from ml import feature_extraction as fe  # noqa: E402

ASSETS = ROOT / "android" / "app" / "src" / "main" / "assets"
TEST_RES = ROOT / "android" / "app" / "src" / "test" / "resources"


def train_compact(parts):
    X_tr, y_tr = evaluate.xy(parts["train"])
    X_val, y_val = evaluate.xy(parts["val"])
    pos = int(y_tr.sum())
    model = XGBClassifier(
        n_estimators=600, max_depth=6, learning_rate=0.08, subsample=0.85, colsample_bytree=0.8,
        min_child_weight=2, tree_method="hist", scale_pos_weight=(len(y_tr) - pos) / pos,
        eval_metric="aucpr", early_stopping_rounds=40, n_jobs=-1, random_state=42)
    model.fit(X_tr, y_tr, eval_set=[(X_val, y_val)], verbose=False)
    cal = CalibratedClassifierCV(FrozenEstimator(model), method="isotonic").fit(X_val, y_val)
    return model, cal


def export_trees(model) -> dict:
    raw = json.loads(model.get_booster().save_raw("json"))
    gb = raw["learner"]["gradient_booster"]["model"]
    names = raw["learner"]["feature_names"]
    assert names == fe.FEATURE_NAMES, "feature order mismatch"
    best = model.best_iteration + 1 if model.best_iteration is not None else len(gb["trees"])
    trees = []
    for t in gb["trees"][:best]:
        trees.append({
            "left": t["left_children"], "right": t["right_children"],
            "feature": t["split_indices"], "value": t["split_conditions"],
            "defaultLeft": [int(x) for x in t["default_left"]],
        })
    return {"trees": trees, "n_trees": best}


def margin_py(trees, x: np.ndarray) -> float:
    total = 0.0
    xf = x.astype(np.float32)
    for t in trees:
        n = 0
        while t["left"][n] != -1:
            v = xf[t["feature"][n]]
            if math.isnan(v):
                n = t["left"][n] if t["defaultLeft"][n] else t["right"][n]
            else:
                n = t["left"][n] if v < np.float32(t["value"][n]) else t["right"][n]
        total += t["value"][n]
    return total


def main() -> None:
    df = dataset.load_dataset()
    parts = evaluate.split_frame(df)
    model, cal = train_compact(parts)
    exported = export_trees(model)

    # Base margin: whatever XGBoost adds on top of the leaf sum (intercept), measured.
    X_te, y_te = evaluate.xy(parts["test"])
    sample = X_te.sample(300, random_state=0)
    margins = model.get_booster().predict(
        __import__("xgboost").DMatrix(sample), output_margin=True,
        iteration_range=(0, exported["n_trees"]))
    leaf_sums = np.array([margin_py(exported["trees"], r) for r in sample.to_numpy()])
    base = float(np.median(margins - leaf_sums))
    assert np.allclose(margins, leaf_sums + base, atol=1e-4), "tree export does not match XGBoost"

    calibrators = [{"x": c.calibrators[0].X_thresholds_.tolist(), "y": c.calibrators[0].y_thresholds_.tolist()}
                   for c in cal.calibrated_classifiers_]

    def score(Xdf: pd.DataFrame) -> np.ndarray:
        return cal.predict_proba(Xdf)[:, 1]

    popular = dataset.tranco_domains(config.POPULAR_DOMAIN_TOP_N)
    pop = set(popular)
    p = score(X_te)
    isp = parts["test"].registered_domain.isin(pop).to_numpy()
    pc = np.where(isp, np.minimum(p, config.POPULAR_DOMAIN_SCORE_CAP), p)
    tail = (~isp) & (y_te == 0)
    metrics = {}
    for t in (config.RISK_THRESHOLD_HIGH, 0.7):
        m = evaluate.metrics(y_te, pc, t)
        metrics[str(t)] = {"precision": m["precision"], "recall": m["recall"],
                           "false_positive_rate": m["false_positive_rate"],
                           "long_tail_false_positive_rate": float((pc[tail] >= t).mean()),
                           "roc_auc_uncapped": evaluate.metrics(y_te, p, t)["roc_auc"]}
    print(json.dumps(metrics, indent=2))

    ASSETS.mkdir(parents=True, exist_ok=True)
    TEST_RES.mkdir(parents=True, exist_ok=True)
    doc = {
        "format": 1, "feature_names": fe.FEATURE_NAMES, "base_margin": base,
        "trees": exported["trees"], "calibrators": calibrators,
        "thresholds": {"high": config.RISK_THRESHOLD_HIGH, "medium": config.RISK_THRESHOLD_MEDIUM},
        "popular_cap": config.POPULAR_DOMAIN_SCORE_CAP,
        "trained_at": pd.Timestamp.now(tz="UTC").isoformat(),
        "dataset": {"rows": len(df), "phishing": int(df.label.sum()), "test_rows": int(len(y_te))},
        "metrics": metrics,
    }
    (ASSETS / "model.json").write_text(json.dumps(doc, separators=(",", ":")))

    # PSL exactly as tldextract parsed it (P = public, V = private).
    snap = Path(tldextract.__file__).parent / ".tld_set_snapshot"
    from tldextract.suffix_list import extract_tlds_from_suffix_list
    public, private = extract_tlds_from_suffix_list(snap.read_text("utf-8"))
    (ASSETS / "psl.txt").write_text(
        "\n".join([f"P {s}" for s in public] + [f"V {s}" for s in private]) + "\n", "utf-8")
    (ASSETS / "popular.txt").write_text("\n".join(popular) + "\n", "utf-8")

    # ---- parity vectors -------------------------------------------------
    rng = random.Random(7)
    urls = rng.sample(list(df.url), 2500)
    urls += [
        "https://alice:hunter2@Example.com/reset/a?token=AbC123xyz&email=bob%40mail.com#frag",
        "http://xn--pple-43d.com/?q=été1", "https://bücher.de/straße?x=1",
        "https://ex.com/", "https://ex.com/?", "https://ex.com:8443/p?a=1&a=2&&b",
        "http://192.168.0.1/login", "http://01.2.3.4/x", "http://[::1]/x", "https://bit.ly/abc",
        "https://paypal.com.secure-check.xyz/signin", "https://evil.workers.dev/x",
        "https://a.b.c.example.co.uk/", "https://ex.com/r?u=https%3A%2F%2Fevil.com",
        "https://www.city.kawasaki.jp/", "https://foo.bar.ck/", "https://www.ck/",
        "https://phish.github.io/login", "https://github.io/", "ex.com/no-scheme",
        "HTTP://UPPER.EXAMPLE.COM/Path?Q=1", "https://example.xn--p1ai/", "https://t.co/x y z",
        "https://user@example.com/", "https://ex.com:/p", "https://ex.com./trailing",
        "https://a.com/%E2%9C%93?x=%zz", "https://пауpal.com/",
        "https://ex.com/a//b", "https://ex.com/a?b=c=d&e", "https://sub.domain.s3.amazonaws.com/x",
    ]
    lex = []
    for u in urls:
        lex.append({"url": u, "normalized": fe.normalize_url(u), "redacted": fe.redact_url(u),
                    "hostname": fe.hostname_of(u),
                    "registered_domain": fe.registered_domain(fe.hostname_of(u)),
                    "features": fe.lexical_features(u)})
    (TEST_RES / "lexical_parity.json").write_text(json.dumps(lex, ensure_ascii=False), "utf-8")

    rows = parts["test"].sample(400, random_state=1)
    X_rows = rows[fe.FEATURE_NAMES].astype(float)
    # Make sure missing-value paths are exercised.
    enriched = parts["test"][parts["test"].enriched == 1].head(150)
    X_rows = pd.concat([X_rows, enriched[fe.FEATURE_NAMES].astype(float)])
    expected = score(X_rows)
    vectors = [{"x": [None if math.isnan(v) else v for v in r], "p": float(pv)}
               for r, pv in zip(X_rows.to_numpy(), expected)]
    (TEST_RES / "model_parity.json").write_text(json.dumps(vectors))
    print(f"exported {exported['n_trees']} trees, model.json "
          f"{(ASSETS / 'model.json').stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
