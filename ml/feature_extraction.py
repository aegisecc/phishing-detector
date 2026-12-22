"""Feature extractors: lexical, DNS, WHOIS, SSL and page content.

Every feature is numeric. Network features that cannot be collected (timeout,
blocked destination, IP-literal host, ...) are NaN; both RandomForest and
XGBoost handle missing values natively, and the training set deliberately mixes
enriched and lexical-only rows so "missing" carries no class signal.

Privacy: features are always computed on ``redact_url(url)``, which keeps the
*shape* of the query string (length, digits, punctuation) but drops its content
and removes the fragment. Training and serving use the same redaction, so there
is no train/serve skew, and secrets in query strings (session tokens, reset
codes, emails) never reach the model, the logs, or a server-side fetch.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import math
import re
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Any, Callable
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

import tldextract

import config
from ml import netsafe

NaN = float("nan")

# Bundled public-suffix snapshot (no network fetch). Private suffixes are on, so
# "evil.github.io" / "x.workers.dev" are their own registered domains.
_TLD = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

SHORTENERS = {
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly", "adf.ly",
    "bit.do", "cutt.ly", "shorturl.at", "rebrand.ly", "tiny.cc", "rb.gy", "t.ly",
    "s.id", "v.gd", "qrco.de", "lnkd.in", "trib.al", "shorte.st", "clck.ru", "u.to",
    "x.co", "soo.gd", "bl.ink", "short.io", "tinyurl.is", "urlz.fr", "2u.pm",
}
# TLDs heavily over-represented in phishing feeds (Spamhaus / Interisle reports).
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "icu", "cfd", "sbs", "click", "link",
    "live", "buzz", "rest", "monster", "cyou", "quest", "bond", "zip", "mov", "work",
    "support", "fit", "loan", "shop", "online", "site", "website", "space", "fun",
    "ru", "cn", "su", "cc", "pw", "vip", "lat", "info", "today", "digital", "beauty",
}
# Platforms where anyone can publish content under the platform's domain.
FREE_HOSTING = {
    "workers.dev", "pages.dev", "web.app", "firebaseapp.com", "github.io", "gitlab.io",
    "netlify.app", "vercel.app", "herokuapp.com", "glitch.me", "repl.co", "replit.dev",
    "weebly.com", "wixsite.com", "000webhostapp.com", "blogspot.com", "wordpress.com",
    "sites.google.com", "storage.googleapis.com", "r2.dev", "ipfs.io", "dweb.link",
    "azurewebsites.net", "web.core.windows.net", "s3.amazonaws.com", "onrender.com",
    "framer.app", "webflow.io", "square.site", "godaddysites.com", "mybluehost.me",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "surge.sh", "fly.dev",
}
SUSPICIOUS_WORDS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification", "secure", "account",
    "update", "confirm", "banking", "password", "wallet", "recover", "unlock", "suspend",
    "billing", "invoice", "payment", "support", "webscr", "authenticate", "auth",
    "validation", "limited", "security", "alert", "customer", "service", "free", "bonus",
    "claim", "gift", "prize", "airdrop", "seed", "kyc",
)
BRANDS = (
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "office", "google",
    "gmail", "amazon", "netflix", "facebook", "instagram", "whatsapp", "meta", "chase",
    "wellsfargo", "bankofamerica", "citi", "hsbc", "barclays", "santander", "dhl", "fedex",
    "ups", "usps", "royalmail", "binance", "coinbase", "metamask", "trustwallet", "ledger",
    "steam", "roblox", "adobe", "dropbox", "docusign", "linkedin", "yahoo", "aol", "att",
    "verizon", "orange", "allegro", "booking", "airbnb", "ebay", "walmart", "irs", "hmrc",
    "telegram", "discord", "twitter", "spotify", "americanexpress", "amex", "visa",
    "mastercard", "itau", "bradesco", "nordea", "swedbank", "posteitaliane", "correos",
)
FREE_CAS = ("let's encrypt", "zerossl", "google trust services", "buypass", "ssl.com free")

LEXICAL_FEATURES = [
    "url_length", "hostname_length", "path_length", "query_length", "num_dots",
    "num_hyphens", "num_underscores", "num_digits", "digit_ratio", "num_special_chars",
    "has_at_symbol", "has_ip", "is_shortener", "domain_entropy", "tld_suspicious",
    "tld_length", "subdomain_depth", "path_depth", "query_param_count", "uses_https",
    "has_nonstandard_port", "has_punycode", "suspicious_word_count", "brand_not_in_domain",
    "double_slash_in_path", "pct_encoded_count", "registered_domain_length",
    "is_free_hosting", "hostname_digit_count", "longest_label_length", "has_embedded_url",
]
DNS_FEATURES = ["dns_record_exists", "dns_ttl", "dns_has_mx", "dns_ns_count"]
WHOIS_FEATURES = ["domain_age_days"]
SSL_FEATURES = [
    "ssl_cert_valid", "ssl_days_until_expiry", "ssl_is_self_signed", "ssl_cert_age_days",
    "ssl_issuer_free_ca",
]
CONTENT_FEATURES = [
    "content_has_login_form", "content_form_action_external", "content_external_links",
    "content_external_link_ratio", "content_redirect_count", "content_favicon_mismatch",
    "content_title_suspicious_words", "content_final_domain_differs",
]
NETWORK_FEATURES = DNS_FEATURES + WHOIS_FEATURES + SSL_FEATURES + CONTENT_FEATURES
FEATURE_NAMES = LEXICAL_FEATURES + NETWORK_FEATURES


# ----------------------------------------------------------------------------
# URL normalisation / redaction
# ----------------------------------------------------------------------------
def _shape(text: str) -> str:
    return "".join("a" if c.isalpha() else "0" if c.isnumeric() else c for c in text)


def _pct_non_ascii(text: str) -> str:
    # What browsers do: UTF-8 percent-encode anything outside printable ASCII.
    return re.sub(r"[^\x21-\x7e]+", lambda m: quote(m.group(), safe=""), text)


def _idna_host(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def normalize_url(url: str) -> str:
    """Bring a URL into the form a browser's ``URL.href`` would have (lowercase
    punycode host, non-ASCII percent-encoded), so API callers and the extension
    produce identical features."""
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    parts = urlsplit(url)
    userinfo, at, hostport = parts.netloc.rpartition("@")
    if hostport.startswith("["):
        hostport = hostport.lower()
    else:
        host, colon, port = hostport.rpartition(":") if ":" in hostport else (hostport, "", "")
        hostport = _idna_host(host.lower().rstrip(".")) + colon + port
    netloc = (_pct_non_ascii(userinfo) + at if at else "") + hostport
    return urlunsplit((parts.scheme.lower(), netloc, _pct_non_ascii(parts.path),
                       _pct_non_ascii(parts.query), _pct_non_ascii(parts.fragment)))


def redact_url(url: str) -> str:
    """Shape-preserving redaction: query/userinfo characters -> a/0, fragment dropped.

    Must match ``redactUrl`` in extension/background.js.
    """
    parts = urlsplit(normalize_url(url))
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, _, hostport = netloc.rpartition("@")
        netloc = _shape(userinfo) + "@" + hostport
    return urlunsplit((parts.scheme.lower(), netloc, parts.path, _shape(parts.query), ""))


def hostname_of(url: str) -> str:
    host = (urlsplit(normalize_url(url)).hostname or "").rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return host


def registered_domain(host: str) -> str:
    ext = _TLD(host)
    return ext.top_domain_under_public_suffix or host


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


# ----------------------------------------------------------------------------
# Lexical
# ----------------------------------------------------------------------------
def lexical_features(url: str) -> dict[str, float]:
    red = redact_url(url)
    parts = urlsplit(red)
    host = hostname_of(red)
    ext = _TLD(host)
    reg = registered_domain(host)
    ip_host = is_ip(host)
    path = parts.path or ""
    lower_url = red.lower()
    lower_path = path.lower()
    labels = [l for l in host.split(".") if l]
    sub_labels = [l for l in ext.subdomain.split(".") if l] if not ip_host else []
    reg_label = ext.domain if not ip_host else ""
    try:
        port = parts.port
    except ValueError:
        port = -1
    digits = sum(c.isdigit() for c in red)
    domain_without_suffix = reg_label.lower()
    brand_elsewhere = any(
        b in (host + lower_path) and b not in domain_without_suffix for b in BRANDS
    )
    return {
        "url_length": len(red),
        "hostname_length": len(host),
        "path_length": len(path),
        "query_length": len(parts.query),
        "num_dots": red.count("."),
        "num_hyphens": red.count("-"),
        "num_underscores": red.count("_"),
        "num_digits": digits,
        "digit_ratio": digits / max(1, len(red)),
        "num_special_chars": sum(red.count(c) for c in "@~%&=!*$+,;'"),
        "has_at_symbol": int("@" in parts.netloc or "@" in path),
        "has_ip": int(ip_host or bool(re.search(r"\b\d{1,3}(?:[.-]\d{1,3}){3}\b", host))),
        "is_shortener": int(reg in SHORTENERS),
        "domain_entropy": _entropy(reg_label),
        "tld_suspicious": int(ext.suffix.split(".")[-1] in SUSPICIOUS_TLDS) if ext.suffix else 0,
        "tld_length": len(ext.suffix.split(".")[-1]) if ext.suffix else 0,
        "subdomain_depth": len(sub_labels),
        "path_depth": len([p for p in path.split("/") if p]),
        "query_param_count": len(parse_qsl(parts.query, keep_blank_values=True)),
        "uses_https": int(parts.scheme == "https"),
        "has_nonstandard_port": int(port not in (None, 80, 443)),
        "has_punycode": int(any(l.startswith("xn--") for l in labels)),
        "suspicious_word_count": sum(lower_url.count(w) for w in SUSPICIOUS_WORDS),
        "brand_not_in_domain": int(brand_elsewhere),
        "double_slash_in_path": int("//" in path),
        "pct_encoded_count": red.count("%"),
        "registered_domain_length": len(reg),
        "is_free_hosting": int(any(host == d or host.endswith("." + d) for d in FREE_HOSTING)),
        "hostname_digit_count": sum(c.isdigit() for c in host),
        "longest_label_length": max((len(l) for l in labels), default=0),
        # The query is redacted to its shape, so "https%3A%2F%2F" reads "aaaaa%0a%0a%0a".
        "has_embedded_url": int(bool(re.search(r"https?(:|%3a)", lower_path) or re.search(
            r"(?:^|[=&])a{4,5}(?::|%0a)(?://|%0a%0a)", parts.query))),
    }


# ----------------------------------------------------------------------------
# DNS / WHOIS
# ----------------------------------------------------------------------------
def dns_features(host: str, timeout: float = 2.0) -> dict[str, float]:
    import dns.exception
    import dns.resolver

    out = {k: NaN for k in DNS_FEATURES}
    if is_ip(host):
        return out
    res = dns.resolver.Resolver()
    res.lifetime = timeout
    res.timeout = timeout
    try:
        ans = res.resolve(host, "A")
        out["dns_record_exists"] = 1
        out["dns_ttl"] = ans.rrset.ttl
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        try:
            ans = res.resolve(host, "AAAA")
            out["dns_record_exists"] = 1
            out["dns_ttl"] = ans.rrset.ttl
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            out["dns_record_exists"] = 0
        except dns.exception.DNSException:
            return out
    except dns.exception.DNSException:
        return out
    reg = registered_domain(host)
    try:
        out["dns_has_mx"] = int(len(res.resolve(reg, "MX")) > 0)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        out["dns_has_mx"] = 0
    except dns.exception.DNSException:
        pass
    try:
        out["dns_ns_count"] = len(res.resolve(reg, "NS"))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        out["dns_ns_count"] = 0
    except dns.exception.DNSException:
        pass
    return out


def _first_date(value: Any) -> dt.datetime | None:
    if isinstance(value, list):
        value = min((v for v in value if isinstance(v, dt.datetime)), default=None)
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    return None


def whois_features(host: str) -> dict[str, float]:
    out = {"domain_age_days": NaN}
    if is_ip(host):
        return out
    import whois  # python-whois

    try:
        record = whois.whois(registered_domain(host), quiet=True, timeout=5)
    except Exception:
        return out
    created = _first_date(getattr(record, "creation_date", None) or record.get("creation_date"))
    if created:
        out["domain_age_days"] = max(0, (dt.datetime.now(dt.timezone.utc) - created).days)
    return out


# ----------------------------------------------------------------------------
# SSL
# ----------------------------------------------------------------------------
def ssl_features(host: str, timeout: float = 2.5) -> tuple[dict[str, float], dict[str, Any]]:
    from cryptography import x509

    out = {k: NaN for k in SSL_FEATURES}
    details: dict[str, Any] = {}
    if is_ip(host):
        return out, details
    try:
        der, verified = netsafe.get_peer_certificate(host, timeout)
    except netsafe.BlockedDestination:
        return out, details
    except (OSError, TimeoutError):
        # Port 443 closed / TLS impossible: a real signal for login pages.
        out["ssl_cert_valid"] = 0
        return out, details
    cert = x509.load_der_x509_certificate(der)
    now = dt.datetime.now(dt.timezone.utc)
    not_after = cert.not_valid_after_utc
    not_before = cert.not_valid_before_utc

    def org(name: x509.Name) -> str:
        for oid in (x509.NameOID.ORGANIZATION_NAME, x509.NameOID.COMMON_NAME):
            attrs = name.get_attributes_for_oid(oid)
            if attrs:
                return str(attrs[0].value)
        return ""

    issuer = org(cert.issuer)
    out["ssl_cert_valid"] = int(verified and not_before <= now <= not_after)
    out["ssl_days_until_expiry"] = (not_after - now).days
    out["ssl_is_self_signed"] = int(cert.issuer == cert.subject)
    out["ssl_cert_age_days"] = max(0, (now - not_before).days)
    out["ssl_issuer_free_ca"] = int(any(ca in issuer.lower() for ca in FREE_CAS))
    details = {"issuer": issuer, "expires": not_after.date().isoformat(), "verified": verified}
    return out, details


# ----------------------------------------------------------------------------
# Content
# ----------------------------------------------------------------------------
def content_features(url: str, timeout: float = 3.0) -> dict[str, float]:
    from bs4 import BeautifulSoup

    out = {k: NaN for k in CONTENT_FEATURES}
    try:
        res = netsafe.safe_get(redact_url(url), timeout=timeout)
    except (netsafe.BlockedDestination, OSError, TimeoutError, ValueError):
        return out
    except Exception:  # http.client edge cases on hostile servers
        return out
    start_reg = registered_domain(hostname_of(url))
    final_reg = registered_domain(hostname_of(res.final_url))
    out["content_redirect_count"] = len(res.redirects)
    out["content_final_domain_differs"] = int(start_reg != final_reg)
    if "html" not in res.content_type.lower() and not res.body.lstrip()[:15].lower().startswith(b"<"):
        out.update(content_has_login_form=0, content_form_action_external=0,
                   content_external_links=0, content_external_link_ratio=0,
                   content_favicon_mismatch=0, content_title_suspicious_words=0)
        return out
    soup = BeautifulSoup(res.body, "html.parser")

    def ext_link(href: str | None) -> bool:
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            return False
        h = hostname_of(href) if "://" in href or href.startswith("//") else ""
        return bool(h) and registered_domain(h) != final_reg

    links = [a.get("href") for a in soup.find_all("a")]
    external = sum(ext_link(h) for h in links)
    forms = soup.find_all("form")
    out["content_has_login_form"] = int(bool(soup.find("input", attrs={"type": re.compile("^password$", re.I)})))
    out["content_form_action_external"] = int(any(ext_link(f.get("action")) for f in forms))
    out["content_external_links"] = external
    out["content_external_link_ratio"] = external / len(links) if links else 0.0
    icon = soup.find("link", rel=lambda r: r and "icon" in (r if isinstance(r, list) else [r]))
    out["content_favicon_mismatch"] = int(bool(icon) and ext_link(icon.get("href")))
    title = (soup.title.string or "") if soup.title else ""
    tl = title.lower()
    out["content_title_suspicious_words"] = sum(w in tl for w in SUSPICIOUS_WORDS) + sum(
        b in tl for b in BRANDS)
    return out


# ----------------------------------------------------------------------------
# Orchestration
# ----------------------------------------------------------------------------
class TTLCache:
    """Tiny thread-safe TTL cache (default when no Flask-Caching backend is given)."""

    def __init__(self, maxsize: int = 4096):
        self._data: dict[str, tuple[float, Any]] = {}
        self._lock = threading.Lock()
        self._max = maxsize

    def get(self, key: str) -> Any:
        with self._lock:
            hit = self._data.get(key)
            if not hit or hit[0] < time.monotonic():
                self._data.pop(key, None)
                return None
            return hit[1]

    def set(self, key: str, value: Any, timeout: int = 300) -> None:
        with self._lock:
            if len(self._data) >= self._max:
                self._data.pop(next(iter(self._data)))
            self._data[key] = (time.monotonic() + timeout, value)


_EXECUTOR = ThreadPoolExecutor(max_workers=32, thread_name_prefix="features")
_DEFAULT_CACHE = TTLCache()


def _cached(cache, key: str, ttl: int, fn: Callable[[], Any]) -> Any:
    hit = cache.get(key)
    if hit is not None:
        return hit
    value = fn()
    cache.set(key, value, timeout=ttl)
    return value


def extract_all(url: str, *, budget: float | None = None, network: bool = True,
                cache=None) -> dict[str, Any]:
    """Return {'features': {...all FEATURE_NAMES}, 'groups': {...}, 'details': {...}}."""
    budget = config.ANALYSIS_BUDGET_SECONDS if budget is None else budget
    cache = cache or _DEFAULT_CACHE
    url = normalize_url(url)
    host = hostname_of(url)
    lex = lexical_features(url)
    groups: dict[str, dict[str, float]] = {
        "lexical": lex,
        "dns": {k: NaN for k in DNS_FEATURES},
        "whois": {k: NaN for k in WHOIS_FEATURES},
        "ssl": {k: NaN for k in SSL_FEATURES},
        "content": {k: NaN for k in CONTENT_FEATURES},
    }
    details: dict[str, Any] = {"ssl": {}, "timed_out": []}
    if network and host:
        ttl = config.DNS_CACHE_TTL
        jobs = {
            "dns": _EXECUTOR.submit(_cached, cache, f"dns:{host}", ttl, lambda: dns_features(host)),
            "whois": _EXECUTOR.submit(_cached, cache, f"whois:{registered_domain(host)}", ttl,
                                      lambda: whois_features(host)),
            "ssl": _EXECUTOR.submit(_cached, cache, f"ssl:{host}", ttl, lambda: ssl_features(host)),
            "content": _EXECUTOR.submit(content_features, url, max(0.5, budget - 0.1)),
        }
        done, _ = wait(jobs.values(), timeout=budget)
        for name, fut in jobs.items():
            if fut not in done:
                details["timed_out"].append(name)
                continue
            try:
                result = fut.result()
            except Exception:
                continue
            if name == "ssl":
                groups["ssl"], details["ssl"] = result
            else:
                groups[name] = result
    features: dict[str, float] = {}
    for g in groups.values():
        features.update(g)
    return {"features": {k: features[k] for k in FEATURE_NAMES}, "groups": groups,
            "details": details, "hostname": host, "registered_domain": registered_domain(host)}
