# Phish Detector

[![Tests](https://github.com/aegisecc/phishing-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/aegisecc/phishing-detector/actions/workflows/ci.yml)

A phishing URL detection system with three parts: an ML pipeline (scikit-learn Random Forest and XGBoost), a Flask REST API, and a Manifest V3 Chrome/Edge extension ("Phish Guard") that checks every page you open and blocks high-risk ones with a warning modal.

![Phish Guard blocking a high-risk page](docs/screenshots/phish-warning.png)

```
ml/            feature_extraction.py  train.py  evaluate.py  retrain_pipeline.py
               dataset.py  model_store.py (signed models)  netsafe.py (SSRF guard)
               review_feedback.py  models/
api/           app.py  routes.py  analyzer.py  cache.py  auth.py  feedback.py  limits.py
extension/     manifest.json  background.js  content.js  popup.*  options.*  shared.js
data/          phishtank_raw/  processed/
tests/         test_features.py  test_api.py  test_model.py
config.py  requirements.txt
```

## Quick start

```bash
python -m venv .venv && .venv/Scripts/activate      # Windows (source .venv/bin/activate elsewhere)
pip install -r requirements.txt

python -m ml.dataset download                        # PhishTank + OpenPhish + Tranco top-1M
python -m ml.dataset harvest-legit --domains 4000    # crawl real pages of popular sites (~5 min)
python -m ml.dataset build --enrich 1500             # features (+ live DNS/WHOIS/SSL/content for 3000 rows, ~10 min)
python -m ml.train                                   # trains RF + XGB, saves + promotes the best model
python -m api.app                                    # serves on http://127.0.0.1:5000
```

On its first start the API prints a newly generated API key, once. Only the key's SHA-256 hash is stored. You can create more keys with `python -m api.auth create --name laptop` and remove them with `python -m api.auth revoke laptop`.

### Install the extension
1. Open `chrome://extensions` (or `edge://extensions`) and turn on **Developer mode**.
2. Click **Load unpacked** and select the `extension/` folder.
3. Open the extension's **Options** page, enter the API endpoint and key, and click **Test connection**.

### Tests
```bash
python -m pytest -q                                   # unit + API + model tests (offline)
API_KEY=pd_... npm run smoke                          # real extension in Edge against a running API
```

## API

All endpoints except `/health` need `Authorization: Bearer <key>`.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/health` | Status and model version. Public. |
| `GET` | `/model/info` | Model version, training date, algorithm, dataset sizes, test metrics, top features. |
| `POST` | `/analyze` | `{"url": "https://..."}` returns the analysis below. Limit: 60/min per key. |
| `POST` | `/feedback` | `{"url", "label": "phishing"\|"legitimate", "predicted_score"?, "comment"?}`. Returns 202 and is **queued for human review**. Limit: 10/min. |

```json
{
  "url": "http://paypal-secure.xyz/verify?aaaa=000",
  "risk_score": 0.87, "classification": "phishing", "confidence": "high",
  "features": { "lexical": {"url_length": 45, "has_ip": 0, "...": "..."},
                "dns": {"dns_record_exists": 1, "dns_has_mx": 0, "...": "..."},
                "whois": {"domain_age_days": 3},
                "ssl": {"ssl_cert_valid": 1, "ssl_days_until_expiry": 12, "ssl_is_self_signed": 0, "...": "..."},
                "content": {"content_has_login_form": 1, "content_redirect_count": 3, "...": "..."} },
  "ssl_details": {"issuer": "Let's Encrypt", "expires": "2027-01-02", "verified": true},
  "risk_factors": ["Very new domain (3 days)", "Login form detected", "SSL expires soon"],
  "recommendation": "Do not proceed - high phishing risk",
  "partial": [], "model_version": 1, "cached": false
}
```

`classification` is `phishing` when the score is ≥ 0.6, `suspicious` when it is ≥ 0.3, and `legitimate` otherwise. `partial` lists any feature groups that missed the 1.8 s time budget. Those groups come back as `null` and the model treats them as missing values.

## Results (model v2, trained 2026-12-15)

The dataset has 60,001 URLs:

- **Phishing:** 14,137 from PhishTank (verified and online) and OpenPhish, capped at 5 per domain.
- **Legit:** 45,864 real pages crawled from 1,808 top-4k sites and 3,043 long-tail sites (Tranco ranks 10k–16k).

Live network features were collected for 3,000 rows. All metrics are on the held-out test split, whose domains never appear in training.

| Threshold | Precision | Recall | False positives (all legit) | False positives (**long-tail legit**, no popularity cap) |
|---|---|---|---|---|
| 0.6 (red warning, default) | 0.963 | 0.787 | 0.9% | 1.5% |
| 0.7 | 0.980 | 0.748 | 0.5% | 0.8% |

These numbers include the popular-domain cap, which is how the API serves scores. Without the cap the model alone reaches ROC-AUC 0.970, precision 0.927 and recall 0.804 at 0.6. The Random Forest beat XGBoost on validation precision; XGBoost had slightly higher recall. Raising the extension's sensitivity slider to 0.7 roughly halves false positives at the cost of about 4 points of recall.

## How it works

**Features** (46 in total, see `ml/feature_extraction.py`):

- **Lexical (31):** lengths, counts of dots, hyphens, digits and special characters, IP host, URL shortener, domain entropy, suspicious TLD, subdomain and path depth, query parameter count, punycode, phishing keywords, a brand name outside the registered domain, free-hosting platform, and an embedded URL.
- **DNS (4):** record exists, TTL, MX present, NS count.
- **WHOIS (1):** domain age.
- **SSL (5):** valid chain, days until expiry, self-signed, certificate age, free CA.
- **Content (8):** login form, form posting to another domain, external links and their ratio, redirect count, favicon from another domain, title keywords, and whether the final domain differs from the first.

The DNS, WHOIS, SSL and content checks run concurrently in a `ThreadPoolExecutor` under a 1.8 s budget. Flask-Caching keeps DNS, WHOIS and SSL results per host for 1 hour, and full analyses for 15 minutes.

**Training.** The Random Forest is tuned with `GridSearchCV` using `GroupKFold`, and XGBoost trains with early stopping. Both get isotonic calibration on the validation set, so `risk_score` behaves like a probability. Selection is done on validation **precision at the 0.6 threshold**, which is how false positives are minimized. Each run saves `model_vN_YYYYMMDD.joblib` with a signed manifest and a feature-importance report (impurity plus permutation importance).

**Retraining.** `python -m ml.retrain_pipeline --daemon` uses APScheduler to run once a day, and `--once` runs a single cycle. Each cycle:

1. Polls PhishTank (it has no webhooks).
2. Merges new verified entries.
3. Retrains once new samples plus newly approved feedback reach 500.
4. Evaluates the candidate and the production model on the same held-out test set.
5. Deploys only if precision does not drop and F1 drops by no more than 0.005.

Every run is appended to `retraining_log.json`. A failure or rejection logs an `ALERT` at ERROR level and leaves production untouched. The API picks up a promoted model on the next request, after verifying its signature.

**Extension behaviour.**

| Score | Indicator | What happens |
|---|---|---|
| < 0.3 | Green shield | Nothing; the page loads normally. |
| 0.3–0.6 | Yellow shield, `!` badge | No interruption. |
| > 0.6 | Red shield, `!!` badge | A centered modal shows the risk %, risk factors, SSL details and DNS details, with **Leave this page** (goes back) and **Proceed anyway** (logged). |

The modal cannot be dismissed by clicking outside it or pressing Escape. Results are cached in `chrome.storage.session` per URL hash. You can trust a domain from the popup or by editing the allowlist on the options page. The popup can also send feedback.

## Changes from the original spec (security and quality)

| Spec | Change | Why |
|---|---|---|
| API fetches the submitted URL | **SSRF guard** (`ml/netsafe.py`): only http/https on ports 80/443. The host is resolved once, every address must be public, and the socket connects to that pinned IP (no DNS rebinding). Each redirect hop is re-checked. Size and time are capped. | Without it, anyone can make the server fetch `http://169.254.169.254/` (cloud credentials), `localhost` admin panels or the intranet. Tests cover a redirect to the metadata IP. |
| Extension sends every visited URL | **URLs are redacted in the browser** before sending. Query-string and userinfo characters become `a`/`0` so the URL keeps its shape, and the `#fragment` is dropped. Training uses the same redaction, so features match. Intranet hosts, private IPs and allowlisted domains are never sent. | Query strings carry session tokens, password-reset codes and email addresses. Your full browsing history should not reach a server, or the server's logs and cache. The server's own fetch also can't consume one-time links. |
| No API auth | **API keys** (`Authorization: Bearer`). Keys are 256-bit and stored only as SHA-256 hashes, compared in constant time. Rate limits apply per key. | An open analyzer is a free SSRF and scanning proxy for anyone, and an open feedback endpoint is free poisoning. |
| `/feedback` feeds retraining | Feedback is **quarantined** until a person approves it (`python -m ml.review_feedback list/approve/reject`). It is de-duplicated per client and the pending queue is capped. | Mass-reporting phishing pages as "legitimate" would otherwise teach the model to miss them (data poisoning). |
| `joblib` models | **HMAC-signed manifests.** The SHA-256 of each model and of the `current.json` pointer is authenticated with a local key. Nothing is unpickled unless both verify. | A joblib file is a pickle, so a swapped model file means code execution on the API server. |
| CORS for the extension | CORS is **off by default** (`CORS_ORIGINS` turns it on for specific origins). | The extension's service worker uses host permissions, which bypass CORS. `Access-Control-Allow-Origin: *` would only let arbitrary websites use your API from a visitor's browser. |
| `content.js` on every page; permissions `tabs`, `activeTab` | `content.js` is **injected only into pages scored high-risk**, targeted at the exact document. Permissions are `storage`, `webNavigation` and `scripting`. | Smaller attack surface and less access. Nothing runs on the 99% of pages that are fine. |
| Warning modal | Uses a **closed shadow DOM** and `<dialog>.showModal()` (top layer, so page z-index can't cover it). Text is set with `textContent` only, never `innerHTML`. It re-attaches if the page removes it. Buttons ignore synthetic (`!isTrusted`) clicks. Escape is blocked. | A phishing page will try to hide or auto-dismiss the warning. Values from the API never become markup (no XSS). |
| `webNavigation.onCompleted` | `onCommitted` (analysis starts before the page finishes loading), plus `onHistoryStateUpdated` for single-page apps. | Warns sooner, and catches route changes inside SPAs. |
| Random 70/15/15 split | The split is **grouped by registered domain** and decided by a hash, so it is stable across retrains. Each phishing domain is capped at 5 URLs. | PhishTank lists one kit hundreds of times. A random split puts the same domain in both train and test and inflates the metrics. A stable test set also makes the deploy gate a fair comparison. |
| Legit data unspecified | Legit URLs are **crawled real pages** (deep links) from about 1,800 popular sites, not bare homepages. | With homepages only, the model learns that any URL with a path is phishing. |
| SMOTE or class weighting | Class weighting. | SMOTE can't interpolate rows with missing network features, and synthetic rows would leak across CV groups. |
| Thresholds only | Domains in the **Tranco top 10k** have their score capped at 0.25. Hosting platforms (`github.io`, `workers.dev`, ...) are counted as separate registered domains, so the cap doesn't cover them. | Popular sites are where nearly all false positives come from. |
| Flask dev server | `waitress`, bound to **127.0.0.1** by default. It sets security headers (`nosniff`, `no-store`, CSP `default-src 'none'`), a 16 KB body limit, JSON-only errors without stack traces, and never logs URLs (only a hash fingerprint). | Production basics. |
| Options page | The API URL must be **https** unless it is localhost. Settings are validated (thresholds ordered, domains normalized, key format checked). | Otherwise the API key and URLs would cross the network in clear text. |
| `pyOpenSSL`, `imbalanced-learn` | Dropped. The stdlib `ssl` and `cryptography` cover certificate parsing, and class weighting replaces SMOTE. | Fewer dependencies. |

## Limitations
- PhishTank lists phishing URLs, but most of them die within days. Network features were collected only for the most recent ~1,500 phish, which are the ones still online. The rest of the training rows are lexical-only, and network features are marked missing (NaN).
- WHOIS is slow and rate-limited by registries. It often misses the 1.8 s budget on a cold cache; the response then lists `whois` under `partial`, and the next lookup for that domain is served from cache.
- The server fetches the page path when it analyzes a URL. That tells a phishing operator that the link was opened, from the server's IP.
- The Tranco cap means phishing hosted on a popular domain with user content (for example `docs.google.com/forms`) is scored low. That is a deliberate trade-off for fewer false positives.
- The rate limiter and caches are in-memory and per process. For several workers, set `RATELIMIT_STORAGE_URI`, `CACHE_TYPE=RedisCache` and `CACHE_REDIS_URL`. Redis then has to be trusted, because cached values are pickled.

## Android app (Phish Guard)

`android/` is a standalone Android app. The model runs on the phone, so no server or laptop is needed.

- **Link gate:** set Phish Guard as the default browser app. Links you tap in WhatsApp, SMS, email and other apps are checked first, then opened in your real browser (Chrome by default; you can pick another in Settings). Medium risk shows a toast. High risk shows a full-screen red warning with **Leave this page** and **Proceed anyway**, which asks you to confirm. Touches are ignored while another app draws over the screen (anti-tapjacking).
- **Share → Check link:** share a link, or a whole message containing one, to Phish Guard. There is also a Check tab where you can type or paste a link.
- **On-device checks:**
  - All 31 lexical features, using the same code paths as Python. `ParityTest` checks the Kotlin port against 2,531 URLs exported from Python.
  - DNS via dnsjava, WHOIS over port 43, TLS certificate checks, and page content via OkHttp + jsoup.
  - The same address guard as the server: public IPs only, the resolved address is pinned, redirects are re-checked, no proxy, no cookies.
- **Model:** a compact XGBoost (373 trees, 0.5 MB) with isotonic calibration, exported by `python scripts/export_mobile.py`. On held-out sites at 0.6 it has 97.5% precision and 78.4% recall, and it wrongly warns on 1.0% of long-tail legit sites.
- **Privacy:** history stores hostnames only. Backups are disabled. Only system CAs are trusted.

```bash
python scripts/export_mobile.py             # after (re)training: refresh model + parity vectors
cd android && ./gradlew testDebugUnitTest assembleDebug
```

---

© 2026 Rafaiel Basem. All rights reserved. Phish Detector™ is a trademark of Rafaiel Basem. This code is published for viewing only. See [LICENSE](LICENSE).
