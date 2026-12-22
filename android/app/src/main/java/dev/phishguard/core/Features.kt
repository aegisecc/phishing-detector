package dev.phishguard.core

import kotlin.math.ln

/** Port of ml/feature_extraction.py lexical features + feature names (same order). */
object Features {
    val SHORTENERS = setOf(
        "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly", "adf.ly",
        "bit.do", "cutt.ly", "shorturl.at", "rebrand.ly", "tiny.cc", "rb.gy", "t.ly",
        "s.id", "v.gd", "qrco.de", "lnkd.in", "trib.al", "shorte.st", "clck.ru", "u.to",
        "x.co", "soo.gd", "bl.ink", "short.io", "tinyurl.is", "urlz.fr", "2u.pm",
    )
    val SUSPICIOUS_TLDS = setOf(
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "icu", "cfd", "sbs", "click", "link",
        "live", "buzz", "rest", "monster", "cyou", "quest", "bond", "zip", "mov", "work",
        "support", "fit", "loan", "shop", "online", "site", "website", "space", "fun",
        "ru", "cn", "su", "cc", "pw", "vip", "lat", "info", "today", "digital", "beauty",
    )
    val FREE_HOSTING = listOf(
        "workers.dev", "pages.dev", "web.app", "firebaseapp.com", "github.io", "gitlab.io",
        "netlify.app", "vercel.app", "herokuapp.com", "glitch.me", "repl.co", "replit.dev",
        "weebly.com", "wixsite.com", "000webhostapp.com", "blogspot.com", "wordpress.com",
        "sites.google.com", "storage.googleapis.com", "r2.dev", "ipfs.io", "dweb.link",
        "azurewebsites.net", "web.core.windows.net", "s3.amazonaws.com", "onrender.com",
        "framer.app", "webflow.io", "square.site", "godaddysites.com", "mybluehost.me",
        "ngrok.io", "ngrok-free.app", "trycloudflare.com", "surge.sh", "fly.dev",
    )
    val SUSPICIOUS_WORDS = listOf(
        "login", "log-in", "signin", "sign-in", "verify", "verification", "secure", "account",
        "update", "confirm", "banking", "password", "wallet", "recover", "unlock", "suspend",
        "billing", "invoice", "payment", "support", "webscr", "authenticate", "auth",
        "validation", "limited", "security", "alert", "customer", "service", "free", "bonus",
        "claim", "gift", "prize", "airdrop", "seed", "kyc",
    )
    val BRANDS = listOf(
        "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "office", "google",
        "gmail", "amazon", "netflix", "facebook", "instagram", "whatsapp", "meta", "chase",
        "wellsfargo", "bankofamerica", "citi", "hsbc", "barclays", "santander", "dhl", "fedex",
        "ups", "usps", "royalmail", "binance", "coinbase", "metamask", "trustwallet", "ledger",
        "steam", "roblox", "adobe", "dropbox", "docusign", "linkedin", "yahoo", "aol", "att",
        "verizon", "orange", "allegro", "booking", "airbnb", "ebay", "walmart", "irs", "hmrc",
        "telegram", "discord", "twitter", "spotify", "americanexpress", "amex", "visa",
        "mastercard", "itau", "bradesco", "nordea", "swedbank", "posteitaliane", "correos",
    )
    val FREE_CAS = listOf("let's encrypt", "zerossl", "google trust services", "buypass", "ssl.com free")

    val LEXICAL = listOf(
        "url_length", "hostname_length", "path_length", "query_length", "num_dots",
        "num_hyphens", "num_underscores", "num_digits", "digit_ratio", "num_special_chars",
        "has_at_symbol", "has_ip", "is_shortener", "domain_entropy", "tld_suspicious",
        "tld_length", "subdomain_depth", "path_depth", "query_param_count", "uses_https",
        "has_nonstandard_port", "has_punycode", "suspicious_word_count", "brand_not_in_domain",
        "double_slash_in_path", "pct_encoded_count", "registered_domain_length",
        "is_free_hosting", "hostname_digit_count", "longest_label_length", "has_embedded_url",
    )
    val DNS = listOf("dns_record_exists", "dns_ttl", "dns_has_mx", "dns_ns_count")
    val WHOIS = listOf("domain_age_days")
    val SSL = listOf(
        "ssl_cert_valid", "ssl_days_until_expiry", "ssl_is_self_signed", "ssl_cert_age_days",
        "ssl_issuer_free_ca",
    )
    val CONTENT = listOf(
        "content_has_login_form", "content_form_action_external", "content_external_links",
        "content_external_link_ratio", "content_redirect_count", "content_favicon_mismatch",
        "content_title_suspicious_words", "content_final_domain_differs",
    )
    val NETWORK = DNS + WHOIS + SSL + CONTENT
    val ALL = LEXICAL + NETWORK

    private val IPISH = Regex("\\b\\d{1,3}(?:[.-]\\d{1,3}){3}\\b")
    private val EMBED_PATH = Regex("https?(:|%3a)")
    private val EMBED_QUERY = Regex("(?:^|[=&])a{4,5}(?::|%0a)(?://|%0a%0a)")

    private fun entropy(s: String): Double {
        if (s.isEmpty()) return 0.0
        val counts = HashMap<Int, Int>()
        s.codePoints().forEach { counts.merge(it, 1, Int::plus) }
        val n = s.codePointCount(0, s.length).toDouble()
        return -counts.values.sumOf { c -> (c / n) * (ln(c / n) / ln(2.0)) }
    }

    /** Python parse_qsl(keep_blank_values=True) length. */
    private fun queryParamCount(q: String): Int = if (q.isEmpty()) 0 else q.split('&').count { it.isNotEmpty() }

    fun lexical(url: String, psl: PublicSuffix): Map<String, Double> {
        val red = Urls.redact(url)
        val parts = Urls.split(red)
        val host = Urls.hostname(red)
        val ext = psl.extract(host)
        val reg = psl.registeredDomain(host)
        val ipHost = Ip.isIp(host)
        val path = parts.path
        val lowerUrl = red.lowercase()
        val lowerPath = path.lowercase()
        val labels = host.split('.').filter { it.isNotEmpty() }
        val subLabels = if (!ipHost) ext.subdomain.split('.').filter { it.isNotEmpty() } else emptyList()
        val regLabel = if (!ipHost) ext.domain else ""
        val port: Int? = try { parts.port } catch (_: InvalidUrlException) { -1 }
        val digits = red.count { it.isDigit() }
        val domainWithoutSuffix = regLabel.lowercase()
        val hostPath = host + lowerPath
        val brandElsewhere = BRANDS.any { it in hostPath && it !in domainWithoutSuffix }
        val tld = if (ext.suffix.isNotEmpty()) ext.suffix.substringAfterLast('.') else ""
        val len = { s: String -> s.codePointCount(0, s.length).toDouble() }
        fun b(v: Boolean) = if (v) 1.0 else 0.0
        return linkedMapOf(
            "url_length" to len(red),
            "hostname_length" to len(host),
            "path_length" to len(path),
            "query_length" to len(parts.query),
            "num_dots" to Urls.countOf(red, ".").toDouble(),
            "num_hyphens" to Urls.countOf(red, "-").toDouble(),
            "num_underscores" to Urls.countOf(red, "_").toDouble(),
            "num_digits" to digits.toDouble(),
            "digit_ratio" to digits / maxOf(1.0, len(red)),
            "num_special_chars" to "@~%&=!*$+,;'".sumOf { Urls.countOf(red, it.toString()) }.toDouble(),
            "has_at_symbol" to b('@' in parts.netloc || '@' in path),
            "has_ip" to b(ipHost || IPISH.containsMatchIn(host)),
            "is_shortener" to b(reg in SHORTENERS),
            "domain_entropy" to entropy(regLabel),
            "tld_suspicious" to b(tld in SUSPICIOUS_TLDS),
            "tld_length" to len(tld),
            "subdomain_depth" to subLabels.size.toDouble(),
            "path_depth" to path.split('/').count { it.isNotEmpty() }.toDouble(),
            "query_param_count" to queryParamCount(parts.query).toDouble(),
            "uses_https" to b(parts.scheme == "https"),
            "has_nonstandard_port" to b(port != null && port != 80 && port != 443),
            "has_punycode" to b(labels.any { it.startsWith("xn--") }),
            "suspicious_word_count" to SUSPICIOUS_WORDS.sumOf { Urls.countOf(lowerUrl, it) }.toDouble(),
            "brand_not_in_domain" to b(brandElsewhere),
            "double_slash_in_path" to b("//" in path),
            "pct_encoded_count" to Urls.countOf(red, "%").toDouble(),
            "registered_domain_length" to len(reg),
            "is_free_hosting" to b(FREE_HOSTING.any { host == it || host.endsWith(".$it") }),
            "hostname_digit_count" to host.count { it.isDigit() }.toDouble(),
            "longest_label_length" to (labels.maxOfOrNull { len(it) } ?: 0.0),
            "has_embedded_url" to b(EMBED_PATH.containsMatchIn(lowerPath) || EMBED_QUERY.containsMatchIn(parts.query)),
        )
    }
}
