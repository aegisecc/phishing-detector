"""Automated retraining with performance gating.

    python -m ml.retrain_pipeline --once         # one check/retrain cycle
    python -m ml.retrain_pipeline --once --force # retrain even below threshold
    python -m ml.retrain_pipeline --daemon       # APScheduler, daily at 03:00

Cycle: poll PhishTank -> merge new verified entries into the raw store ->
if new samples (+ newly approved feedback) >= RETRAIN_TRIGGER_SAMPLES rebuild
the dataset and train a candidate -> evaluate candidate AND production on the
same held-out test split -> promote only if the gate passes -> append a record
to retraining_log.json. Failures and regressions are logged at ERROR level
(the alert hook) and the production model is left untouched.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import os
import tempfile
import traceback
from pathlib import Path

import pandas as pd

import config
from ml import dataset, evaluate, model_store

log = logging.getLogger("retrain")
STATE_FILE = config.PROCESSED_DIR / "retrain_state.json"


def alert(message: str) -> None:
    """Alert hook. Logs at ERROR; extend here (email/Slack) if needed."""
    log.error("ALERT: %s", message)


def _load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except (OSError, ValueError):
        return {"approved_feedback_trained": 0}


def _save_state(state: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, indent=2))


def append_log(entry: dict, path: Path | None = None) -> None:
    path = path or config.RETRAINING_LOG
    try:
        history = json.loads(path.read_text())
        if not isinstance(history, list):
            history = []
    except (OSError, ValueError):
        history = []
    history.append(entry)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(history, indent=2, default=str))
    tmp.replace(path)


def fetch_and_merge_phishtank(raw_path: Path = dataset.PHISHTANK_CSV) -> int:
    """Download the current feed and merge it into the local store. Returns #new rows."""
    with tempfile.TemporaryDirectory() as tmp:
        fresh_path = Path(tmp) / "fresh.csv"
        dataset._download(dataset.phishtank_url(), fresh_path)
        fresh = pd.read_csv(fresh_path, dtype=str, on_bad_lines="skip")
    required = {"phish_id", "url", "submission_time", "verified", "online"}
    if not required.issubset(fresh.columns):
        raise ValueError("PhishTank feed format changed; refusing to merge")
    if raw_path.exists():
        old = pd.read_csv(raw_path, dtype=str, on_bad_lines="skip")
        new_rows = fresh[~fresh.phish_id.isin(set(old.phish_id))]
        merged = pd.concat([old, new_rows], ignore_index=True)
    else:
        new_rows, merged = fresh, fresh
    merged.to_csv(raw_path, index=False)
    return int(((new_rows.verified == "yes") & (new_rows.online == "yes")).sum())


def run_cycle(force: bool = False, fetch=fetch_and_merge_phishtank, enrich: int | None = None) -> dict:
    started = dt.datetime.now(dt.timezone.utc)
    entry: dict = {"started_at": started.isoformat(), "status": "unknown"}
    try:
        state = _load_state()
        new_phish = fetch()
        try:
            from api.feedback import FeedbackStore
            approved = len(FeedbackStore().approved())
        except Exception:
            approved = state["approved_feedback_trained"]
        new_feedback = max(0, approved - state["approved_feedback_trained"])
        new_total = new_phish + new_feedback
        entry.update(new_phishtank_samples=new_phish, new_feedback_samples=new_feedback)
        if new_total < config.RETRAIN_TRIGGER_SAMPLES and not force:
            entry["status"] = "skipped"
            entry["reason"] = f"{new_total} new samples < threshold {config.RETRAIN_TRIGGER_SAMPLES}"
            return entry

        enrich = int(os.environ.get("RETRAIN_ENRICH", 1500)) if enrich is None else enrich
        df = dataset.build(enrich=enrich)
        entry["dataset_size"] = len(df)
        from ml import train  # heavy import

        result = train.train(df, promote=False)
        test_df = result["test_df"]
        candidate_report = evaluate.full_report(result["bundle"], test_df)
        try:
            prod_bundle, prod_manifest = model_store.load_current()
            prod_report = evaluate.full_report(prod_bundle, test_df)
            entry["production_model"] = prod_manifest["file"]
        except FileNotFoundError:
            prod_report = None
        ok, reason = evaluate.should_deploy(candidate_report, prod_report)
        entry.update(candidate_model=result["name"], candidate_metrics=candidate_report["high"],
                     production_metrics=prod_report["high"] if prod_report else None,
                     deployed=ok, reason=reason)
        if ok:
            model_store.promote(result["name"])
            state["approved_feedback_trained"] = approved
            _save_state(state)
            entry["status"] = "deployed"
        else:
            entry["status"] = "rejected"
            alert(f"candidate {result['name']} not deployed: {reason}")
        return entry
    except Exception as exc:
        entry["status"] = "failed"
        entry["error"] = f"{type(exc).__name__}: {exc}"
        alert(f"retraining failed: {entry['error']}\n{traceback.format_exc()}")
        return entry
    finally:
        entry["finished_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
        append_log(entry)
        log.info("retrain cycle: %s", entry.get("status"))


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    p = argparse.ArgumentParser()
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--once", action="store_true")
    g.add_argument("--daemon", action="store_true")
    p.add_argument("--force", action="store_true")
    p.add_argument("--hour", type=int, default=3)
    a = p.parse_args()
    if a.once:
        print(json.dumps(run_cycle(force=a.force), indent=2, default=str))
        return
    from apscheduler.schedulers.blocking import BlockingScheduler

    sched = BlockingScheduler(timezone="UTC")
    sched.add_job(run_cycle, "cron", hour=a.hour, minute=0, max_instances=1, coalesce=True)
    log.info("retraining scheduled daily at %02d:00 UTC", a.hour)
    sched.start()


if __name__ == "__main__":
    main()
