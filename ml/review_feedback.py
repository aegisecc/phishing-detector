"""Human review of user feedback before it can influence training.

    python -m ml.review_feedback list
    python -m ml.review_feedback approve 3 4 7
    python -m ml.review_feedback reject 5
"""
from __future__ import annotations

import argparse

from api.feedback import FeedbackStore


def main() -> None:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list")
    ls.add_argument("--limit", type=int, default=50)
    for name in ("approve", "reject"):
        s = sub.add_parser(name)
        s.add_argument("ids", type=int, nargs="+")
    a = p.parse_args()
    store = FeedbackStore()
    if a.cmd == "list":
        for r in store.pending(a.limit):
            score = "-" if r["predicted_score"] is None else f"{r['predicted_score']:.2f}"
            print(f"#{r['id']:<5} {r['label']:<10} model={score:<5} {r['client']:<10} {r['url']}"
                  + (f"\n       comment: {r['comment']!r}" if r["comment"] else ""))
    else:
        n = store.set_status(a.ids, "approved" if a.cmd == "approve" else "rejected")
        print(f"{n} updated")


if __name__ == "__main__":
    main()
