"""Evaluation metrics, deterministic splits and the deployment gate.

    python -m ml.evaluate            # evaluate the production model on the test split
"""
from __future__ import annotations

import hashlib
import json

import numpy as np
import pandas as pd
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)

import config
from ml import feature_extraction as fe


def split_of(registered_domain: str) -> str:
    """Stable 70/15/15 split keyed on registered domain.

    Hash-based, so a domain lands in the same split on every retrain: the test
    set stays comparable between production and candidate models and no domain
    leaks across splits.
    """
    bucket = int(hashlib.sha256(registered_domain.encode()).hexdigest()[:8], 16) % 100
    return "train" if bucket < 70 else "val" if bucket < 85 else "test"


def split_frame(df: pd.DataFrame) -> dict[str, pd.DataFrame]:
    s = df.registered_domain.astype(str).map(split_of)
    return {name: df[s == name] for name in ("train", "val", "test")}


def xy(df: pd.DataFrame) -> tuple[pd.DataFrame, np.ndarray]:
    return df[fe.FEATURE_NAMES].astype(float), df.label.to_numpy(dtype=int)


def predict_proba(bundle: dict, X: pd.DataFrame) -> np.ndarray:
    return bundle["estimator"].predict_proba(X[bundle["feature_names"]])[:, 1]


def metrics(y: np.ndarray, proba: np.ndarray, threshold: float | None = None) -> dict:
    threshold = config.RISK_THRESHOLD_HIGH if threshold is None else threshold
    pred = (proba >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "threshold": threshold,
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, proba)) if len(set(y)) > 1 else float("nan"),
        "average_precision": float(average_precision_score(y, proba)) if len(set(y)) > 1 else float("nan"),
        "false_positive_rate": float(fp / max(1, fp + tn)),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "n": int(len(y)),
    }


def full_report(bundle: dict, df: pd.DataFrame) -> dict:
    X, y = xy(df)
    proba = predict_proba(bundle, X)
    report = {"high": metrics(y, proba, config.RISK_THRESHOLD_HIGH),
              "medium": metrics(y, proba, config.RISK_THRESHOLD_MEDIUM)}
    enriched = df.get("enriched")
    if enriched is not None and enriched.sum() > 20:
        m = enriched.to_numpy() == 1
        report["high_enriched_only"] = metrics(y[m], proba[m], config.RISK_THRESHOLD_HIGH)
    return report


def should_deploy(candidate: dict, production: dict | None,
                  f1_tolerance: float | None = None) -> tuple[bool, str]:
    """Gate: precision must not drop (FP minimisation is the priority) and F1 may drop
    by at most ``f1_tolerance``. Both reports must come from the same test set."""
    if production is None:
        return True, "no production model"
    tol = config.RETRAIN_F1_TOLERANCE if f1_tolerance is None else f1_tolerance
    c, p = candidate["high"], production["high"]
    if c["precision"] + 1e-9 < p["precision"]:
        return False, f"precision dropped {p['precision']:.4f} -> {c['precision']:.4f}"
    if c["f1"] + tol < p["f1"]:
        return False, f"F1 dropped {p['f1']:.4f} -> {c['f1']:.4f}"
    return True, "candidate >= production"


def main() -> None:
    from ml import dataset, model_store

    bundle, manifest = model_store.load_current()
    test = split_frame(dataset.load_dataset())["test"]
    print(json.dumps({"model": manifest["file"], "test": full_report(bundle, test)}, indent=2))


if __name__ == "__main__":
    main()
