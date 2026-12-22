"""Dataset collection and preprocessing.

    python -m ml.dataset download          # PhishTank + OpenPhish + Tranco
    python -m ml.dataset harvest-legit     # crawl Tranco homepages for real deep links
    python -m ml.dataset build --enrich 1500

Design notes
* Legitimate URLs are harvested from real pages of popular sites instead of
  using bare homepages; otherwise the model just learns "has a path = phishing".
* Phishing kits are posted hundreds of times under one domain, so phishing rows
  are capped per registered domain and the train/val/test split is grouped by
  registered domain (no domain appears in two splits -> honest metrics).
* Network features are collected for a balanced subsample (``--enrich``) of the
  most recently verified phish, which are the ones still online.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import random
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import pandas as pd
import requests

import config
from ml import feature_extraction as fe
from ml import netsafe

log = logging.getLogger("dataset")

PHISHTANK_CSV = config.RAW_DIR / "online-valid.csv"
OPENPHISH_TXT = config.RAW_DIR / "openphish.txt"
TRANCO_ZIP = config.RAW_DIR / "tranco.zip"
LEGIT_CSV = config.RAW_DIR / "legit_harvested.csv"
DATASET_CSV = config.PROCESSED_DIR / "dataset.csv"
MAX_DOWNLOAD = 200 * 1024 * 1024
MAX_PER_PHISH_DOMAIN = 5


def phishtank_url() -> str:
    if config.PHISHTANK_API_KEY:
        return f"https://data.phishtank.com/data/{config.PHISHTANK_API_KEY}/online-valid.csv"
    return "https://data.phishtank.com/data/online-valid.csv"


def _download(url: str, dest: Path) -> int:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    size = 0
    with requests.get(url, stream=True, timeout=60,
                      headers={"User-Agent": config.PHISHTANK_USER_AGENT}) as r:
        r.raise_for_status()
        with open(tmp, "wb") as fh:
            for chunk in r.iter_content(1 << 16):
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise ValueError(f"{url} exceeds {MAX_DOWNLOAD} bytes")
                fh.write(chunk)
    tmp.replace(dest)
    return size


def download_all() -> None:
    _download(phishtank_url(), PHISHTANK_CSV)
    _download("https://openphish.com/feed.txt", OPENPHISH_TXT)
    _download("https://tranco-list.eu/top-1m.csv.zip", TRANCO_ZIP)


def load_phishtank(path: Path = PHISHTANK_CSV) -> pd.DataFrame:
    df = pd.read_csv(path, usecols=["phish_id", "url", "submission_time", "verified", "online"],
                     dtype=str, on_bad_lines="skip")
    df = df[(df.verified == "yes") & (df.online == "yes")]
    df = df[df.url.str.len().between(8, config.MAX_URL_LENGTH)]
    df = df[df.url.str.match(r"^https?://", case=False)]
    return df.assign(source="phishtank")


def load_openphish(path: Path = OPENPHISH_TXT) -> pd.DataFrame:
    if not path.exists():
        return pd.DataFrame(columns=["url", "source"])
    urls = [u.strip() for u in path.read_text("utf-8", "ignore").splitlines()
            if u.strip().lower().startswith(("http://", "https://"))]
    return pd.DataFrame({"url": urls, "source": "openphish"})


def tranco_domains(n: int, path: Path = TRANCO_ZIP) -> list[str]:
    with zipfile.ZipFile(path) as zf:
        name = zf.namelist()[0]
        with zf.open(name) as fh:
            rows = csv.reader(io.TextIOWrapper(fh, "utf-8"))
            out = []
            for rank, domain in rows:
                out.append(domain.strip().lower())
                if len(out) >= n:
                    break
    return out


# ----------------------------------------------------------------------------
def _harvest_one(domain: str, per_site: int) -> list[str]:
    from bs4 import BeautifulSoup

    for start in (f"https://{domain}/", f"https://www.{domain}/"):
        try:
            res = netsafe.safe_get(start, timeout=6)
        except Exception:
            continue
        if res.status >= 400 or not res.body:
            continue
        base_reg = fe.registered_domain(fe.hostname_of(res.final_url))
        if base_reg != domain:  # redirected off-site (parked, geo-site, ...)
            continue
        soup = BeautifulSoup(res.body, "html.parser")
        found: list[str] = [res.final_url]
        seen = {res.final_url}
        hrefs = [a.get("href") for a in soup.find_all("a", href=True)]
        random.Random(domain).shuffle(hrefs)
        for href in hrefs:
            absu = urljoin(res.final_url, href).split("#")[0]
            if not absu.startswith(("http://", "https://")) or absu in seen:
                continue
            if fe.registered_domain(fe.hostname_of(absu)) != domain:
                continue
            seen.add(absu)
            found.append(absu)
            if len(found) >= per_site:
                break
        return found
    return []


def harvest_legit(n_domains: int = 3000, per_site: int = 12, skip_top: int = 0,
                  out: Path | None = None) -> pd.DataFrame:
    """Crawl Tranco top sites and collect real same-site links (one page per site)."""
    domains = tranco_domains(n_domains + skip_top)[skip_top:]
    rows: list[dict] = []
    with ThreadPoolExecutor(max_workers=64) as pool:
        futs = {pool.submit(_harvest_one, d, per_site): d for d in domains}
        for i, fut in enumerate(as_completed(futs), 1):
            for u in fut.result():
                rows.append({"url": u, "source": "tranco_crawl", "site": futs[fut]})
            if i % 250 == 0:
                log.info("harvested %d/%d sites, %d urls", i, len(domains), len(rows))
    df = pd.DataFrame(rows).drop_duplicates("url")
    out = out or (LEGIT_CSV if not skip_top else
                  LEGIT_CSV.with_name(f"legit_harvested_rank{skip_top}.csv"))
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out, index=False)
    return df


# ----------------------------------------------------------------------------
def _cap_per_domain(df: pd.DataFrame, cap: int) -> pd.DataFrame:
    return df.groupby("registered_domain", group_keys=False).head(cap)


def load_feedback_rows() -> pd.DataFrame:
    """Approved user feedback (see ``python -m ml.review_feedback``)."""
    from api.feedback import FeedbackStore

    store = FeedbackStore()
    rows = store.approved()
    return pd.DataFrame(
        [{"url": r["url"], "label": int(r["label"] == "phishing"), "source": "feedback"}
         for r in rows],
        columns=["url", "label", "source"])


def assemble(max_legit_per_site: int = 12) -> pd.DataFrame:
    phish = pd.concat([load_phishtank(), load_openphish()], ignore_index=True)
    phish["label"] = 1
    # All crawls: top sites + long-tail (rank > POPULAR_DOMAIN_TOP_N) sites. The long tail
    # matters: those sites get no popular-domain cap, so the model itself must clear them.
    legit = pd.concat([pd.read_csv(f) for f in sorted(LEGIT_CSV.parent.glob("legit_harvested*.csv"))],
                      ignore_index=True).drop_duplicates("url")
    legit = legit.groupby("site", group_keys=False).head(max_legit_per_site)
    legit["label"] = 0
    df = pd.concat([phish, legit, load_feedback_rows()], ignore_index=True)
    df["url"] = df.url.map(fe.normalize_url)
    df["redacted"] = df.url.map(fe.redact_url)
    df = df.drop_duplicates("redacted")
    df["registered_domain"] = df.url.map(lambda u: fe.registered_domain(fe.hostname_of(u)))
    # A domain must not be labelled both ways (compromised popular sites): drop phish rows
    # whose registered domain is in the legit crawl; such cases are what the
    # popular-domain cap in the analyzer handles anyway.
    legit_domains = set(df.loc[df.label == 0, "registered_domain"])
    df = df[~((df.label == 1) & df.registered_domain.isin(legit_domains))]
    phish_part = df[df.label == 1]
    if "submission_time" in phish_part:
        phish_part = phish_part.sort_values("submission_time", ascending=False, na_position="last")
    df = pd.concat([_cap_per_domain(phish_part, MAX_PER_PHISH_DOMAIN), df[df.label == 0]])
    return df.reset_index(drop=True)


def _enrich(url: str) -> dict:
    res = fe.extract_all(url, budget=8.0, network=True)
    return {k: res["features"][k] for k in fe.NETWORK_FEATURES}


def _previous_enrichment(path: Path) -> dict[str, dict]:
    """Network features from an earlier build, so rebuilding doesn't re-scan everything."""
    if not path.exists():
        return {}
    old = pd.read_csv(path)
    old = old[old.enriched == 1]
    return {u: row for u, row in zip(old.url, old[fe.NETWORK_FEATURES].to_dict("records"))}


def build(enrich: int = 1500, seed: int = 42, out: Path = DATASET_CSV) -> pd.DataFrame:
    previous = _previous_enrichment(out)
    df = assemble()
    log.info("assembled %d rows (%d phishing, %d legit)", len(df), df.label.sum(),
             (df.label == 0).sum())
    lex = pd.DataFrame([fe.lexical_features(u) for u in df.url])
    df = pd.concat([df.reset_index(drop=True), lex], axis=1)
    for col in fe.NETWORK_FEATURES:
        df[col] = float("nan")
    df["enriched"] = 0
    if enrich:
        rng = random.Random(seed)
        phish_idx = list(df.index[df.label == 1][: enrich])  # newest phish: most likely online
        legit_idx = list(df.index[df.label == 0])
        rng.shuffle(legit_idx)
        # Long-tail legit sites first (they are what the model must get right), then reuse.
        tail = set(LEGIT_CSV.parent.glob("legit_harvested_rank*.csv"))
        tail_urls = set(pd.concat([pd.read_csv(f).url for f in tail])) if tail else set()
        legit_idx.sort(key=lambda i: (df.at[i, "url"] not in tail_urls, df.at[i, "url"] not in previous))
        targets = phish_idx + legit_idx[: len(phish_idx)]
        todo = []
        for i in targets:
            hit = previous.get(df.at[i, "url"])
            if hit is not None:
                for k, v in hit.items():
                    df.at[i, k] = v
                df.at[i, "enriched"] = 1
            else:
                todo.append(i)
        log.info("enrichment: %d reused, %d to collect", len(targets) - len(todo), len(todo))
        with ThreadPoolExecutor(max_workers=48) as pool:
            futs = {pool.submit(_enrich, df.at[i, "url"]): i for i in todo}
            for n, fut in enumerate(as_completed(futs), 1):
                i = futs[fut]
                try:
                    for k, v in fut.result().items():
                        df.at[i, k] = v
                    df.at[i, "enriched"] = 1
                except Exception as exc:
                    log.debug("enrich failed: %s", exc)
                if n % 200 == 0:
                    log.info("enriched %d/%d", n, len(targets))
    out.parent.mkdir(parents=True, exist_ok=True)
    cols = ["url", "redacted", "registered_domain", "source", "label", "enriched"] + fe.FEATURE_NAMES
    df[cols].to_csv(out, index=False)
    log.info("wrote %s", out)
    return df[cols]


def load_dataset(path: Path = DATASET_CSV) -> pd.DataFrame:
    return pd.read_csv(path)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("download")
    h = sub.add_parser("harvest-legit")
    h.add_argument("--domains", type=int, default=3000)
    h.add_argument("--per-site", type=int, default=12)
    h.add_argument("--skip-top", type=int, default=0, help="start at this Tranco rank (long tail)")
    b = sub.add_parser("build")
    b.add_argument("--enrich", type=int, default=1500)
    args = p.parse_args()
    if args.cmd == "download":
        download_all()
    elif args.cmd == "harvest-legit":
        df = harvest_legit(args.domains, args.per_site, args.skip_top)
        print(json.dumps({"urls": len(df), "sites": df.site.nunique()}))
    else:
        df = build(args.enrich)
        print(json.dumps({"rows": len(df), "phishing": int(df.label.sum()),
                          "enriched": int(df.enriched.sum())}))


if __name__ == "__main__":
    main()
