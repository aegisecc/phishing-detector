"""Train Random Forest (GridSearchCV) + XGBoost, calibrate, pick the best, save.

    python -m ml.train [--no-promote] [--quick]

Imbalance is handled with class weighting rather than SMOTE: SMOTE cannot
interpolate rows with missing (NaN) network features, and synthetic URLs
would leak across the grouped CV folds.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import platform

import numpy as np
import pandas as pd
import sklearn
import xgboost
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.frozen import FrozenEstimator
from sklearn.inspection import permutation_importance
from sklearn.model_selection import GridSearchCV, GroupKFold
from xgboost import XGBClassifier

import config
from ml import dataset, evaluate, model_store
from ml import feature_extraction as fe

log = logging.getLogger("train")


def train_random_forest(X, y, groups, quick: bool = False) -> RandomForestClassifier:
    grid = {"max_depth": [None, 40], "min_samples_leaf": [1, 3], "max_features": ["sqrt", 0.25]}
    if quick:
        grid = {"max_depth": [None], "min_samples_leaf": [1], "max_features": ["sqrt"]}
    rf = RandomForestClassifier(n_estimators=100 if quick else 300, class_weight="balanced",
                                n_jobs=-1, random_state=42)
    search = GridSearchCV(rf, grid, scoring="average_precision", cv=GroupKFold(n_splits=3),
                          n_jobs=1, refit=True)
    search.fit(X, y, groups=groups)
    log.info("RF best params %s (cv AP %.4f)", search.best_params_, search.best_score_)
    return search.best_estimator_, search.best_params_


def train_xgboost(X, y, X_val, y_val, quick: bool = False) -> XGBClassifier:
    pos = max(1, int(y.sum()))
    model = XGBClassifier(
        n_estimators=150 if quick else 800, max_depth=7, learning_rate=0.06, subsample=0.85,
        colsample_bytree=0.8, min_child_weight=2, reg_lambda=1.0, tree_method="hist",
        scale_pos_weight=(len(y) - pos) / pos, eval_metric="aucpr",
        early_stopping_rounds=None if quick else 50, n_jobs=-1, random_state=42)
    model.fit(X, y, eval_set=[(X_val, y_val)], verbose=False)
    return model


def calibrate(model, X_val, y_val):
    cal = CalibratedClassifierCV(FrozenEstimator(model), method="isotonic")
    return cal.fit(X_val, y_val)


def importance_report(bundle: dict, rf, X_test: pd.DataFrame, y_test) -> list[dict]:
    sample = X_test.sample(min(3000, len(X_test)), random_state=0)
    ys = pd.Series(y_test, index=X_test.index).loc[sample.index].to_numpy()
    perm = permutation_importance(bundle["estimator"], sample, ys, scoring="average_precision",
                                  n_repeats=3, random_state=0, n_jobs=1)
    rows = [{"feature": f, "rf_impurity": float(rf.feature_importances_[i]),
             "permutation_ap_drop": float(perm.importances_mean[i])}
            for i, f in enumerate(fe.FEATURE_NAMES)]
    return sorted(rows, key=lambda r: -r["permutation_ap_drop"])


def train(df: pd.DataFrame | None = None, quick: bool = False, promote: bool = True) -> dict:
    df = dataset.load_dataset() if df is None else df
    parts = evaluate.split_frame(df)
    X_tr, y_tr = evaluate.xy(parts["train"])
    X_val, y_val = evaluate.xy(parts["val"])
    X_te, y_te = evaluate.xy(parts["test"])
    log.info("train %d / val %d / test %d", len(y_tr), len(y_val), len(y_te))

    rf, rf_params = train_random_forest(X_tr, y_tr, parts["train"].registered_domain, quick)
    xgb = train_xgboost(X_tr, y_tr, X_val, y_val, quick)

    candidates = {}
    for name, model in (("random_forest", rf), ("xgboost", xgb)):
        bundle = {"estimator": calibrate(model, X_val, y_val), "feature_names": fe.FEATURE_NAMES,
                  "algorithm": name}
        val_rep = evaluate.full_report(bundle, parts["val"])
        candidates[name] = (bundle, val_rep)
        log.info("%s val: AP %.4f precision@%.2f %.4f recall %.4f", name,
                 val_rep["high"]["average_precision"], config.RISK_THRESHOLD_HIGH,
                 val_rep["high"]["precision"], val_rep["high"]["recall"])

    # Select on validation: precision at the HIGH threshold first, then AP.
    best_name = max(candidates, key=lambda n: (round(candidates[n][1]["high"]["precision"], 3),
                                               candidates[n][1]["high"]["average_precision"]))
    best_bundle, best_val = candidates[best_name]
    test_rep = evaluate.full_report(best_bundle, parts["test"])
    comparison = {n: evaluate.full_report(b, parts["test"])["high"] for n, (b, _) in candidates.items()}
    importance = importance_report(best_bundle, rf, X_te, y_te)

    metadata = {
        "algorithm": best_name,
        "trained_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "dataset": {"rows": len(df), "phishing": int(df.label.sum()),
                    "legit": int((df.label == 0).sum()), "enriched": int(df.get("enriched", pd.Series([0])).sum()),
                    "train": len(y_tr), "val": len(y_val), "test": len(y_te)},
        "rf_params": rf_params,
        "validation": best_val,
        "test": test_rep,
        "test_comparison": comparison,
        "feature_importance_top": importance[:15],
        "thresholds": {"high": config.RISK_THRESHOLD_HIGH, "medium": config.RISK_THRESHOLD_MEDIUM},
        "versions": {"python": platform.python_version(), "sklearn": sklearn.__version__,
                     "xgboost": xgboost.__version__},
    }
    name = model_store.save_model(best_bundle, metadata)
    report_path = config.MODELS_DIR / name.replace(".joblib", "_feature_importance.json")
    report_path.write_text(json.dumps(importance, indent=2))
    if promote:
        model_store.promote(name)
    log.info("saved %s (%s); test precision %.4f recall %.4f F1 %.4f AUC %.4f", name, best_name,
             test_rep["high"]["precision"], test_rep["high"]["recall"], test_rep["high"]["f1"],
             test_rep["high"]["roc_auc"])
    return {"name": name, "bundle": best_bundle, "metadata": metadata, "test_df": parts["test"]}


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    p = argparse.ArgumentParser()
    p.add_argument("--quick", action="store_true", help="tiny grid, for smoke tests")
    p.add_argument("--no-promote", action="store_true")
    a = p.parse_args()
    out = train(quick=a.quick, promote=not a.no_promote)
    print(json.dumps({"model": out["name"], "test": out["metadata"]["test"]["high"],
                      "comparison": out["metadata"]["test_comparison"]}, indent=2))


if __name__ == "__main__":
    np.seterr(all="ignore")
    main()
