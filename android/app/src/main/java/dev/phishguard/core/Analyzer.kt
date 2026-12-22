package dev.phishguard.core

import dev.phishguard.net.Probes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.withTimeoutOrNull
import java.security.MessageDigest

enum class Level { LOW, MEDIUM, HIGH }

data class Analysis(
    val redactedUrl: String,
    val hostname: String,
    val registeredDomain: String,
    val score: Double,
    val level: Level,
    val confidence: String,
    val features: Map<String, Double>,
    val ssl: Probes.SslDetails?,
    val riskFactors: List<String>,
    val partial: List<String>,
    val popular: Boolean,
)

/** Same validation as api/analyzer.py::validate_url. Returns the normalized URL. */
fun validateUrl(raw: String): String {
    val url = raw.trim()
    if (url.isEmpty() || url.length > 2048) throw InvalidUrlException("URL must be 1-2048 characters")
    if (url.any { it.code < 0x20 || it.code == 0x7f }) throw InvalidUrlException("URL contains control characters")
    val norm = Urls.normalize(url)
    val parts = Urls.split(norm)
    if (parts.scheme !in setOf("http", "https")) throw InvalidUrlException("Only web links (http/https) can be checked")
    parts.port
    val host = Urls.hostname(norm)
    if (host.isEmpty()) throw InvalidUrlException("Link has no host")
    if (Ip.isIp(host)) {
        val h = host.trim('[', ']')
        val private = if (Ip.isIpv4(h)) {
            val b = h.split('.').map { it.toInt() }
            b[0] in setOf(0, 10, 127) || b[0] >= 224 || (b[0] == 169 && b[1] == 254) ||
                (b[0] == 172 && b[1] in 16..31) || (b[0] == 192 && b[1] == 168) || (b[0] == 100 && b[1] in 64..127)
        } else true // IPv6 literals: not analysed
        if (private) throw InvalidUrlException("Private/internal addresses are not checked")
    } else if ('.' !in host || listOf(".local", ".internal", ".lan", ".home.arpa", ".localhost").any { host.endsWith(it) }) {
        throw InvalidUrlException("Internal hostnames are not checked")
    }
    return norm
}

class Analyzer(
    val psl: PublicSuffix,
    val model: Model,
    private val popular: Set<String>,
    private val probes: Probes?,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val hostCache = TtlCache(1024)
    private val resultCache = TtlCache(256)

    private fun fingerprint(s: String) =
        MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }

    private fun <T : Any> cachedAsync(key: String, ttlMs: Long, block: () -> T): Deferred<T> = scope.async {
        @Suppress("UNCHECKED_CAST")
        (hostCache.get(key) as T?) ?: block().also { hostCache.put(key, it, ttlMs) }
    }

    suspend fun analyze(
        rawUrl: String,
        thresholdHigh: Double = model.thresholdHigh,
        thresholdMedium: Double = model.thresholdMedium,
        network: Boolean = true,
        budgetMs: Long = 3000,
    ): Analysis {
        val url = validateUrl(rawUrl)
        val redacted = Urls.redact(url)
        val key = fingerprint("$redacted|$network")
        @Suppress("UNCHECKED_CAST")
        val features = (resultCache.get(key) as Pair<Map<String, Double>, Probes.SslDetails?>?)
        val host = Urls.hostname(redacted)
        val reg = psl.registeredDomain(host)
        val partial = mutableListOf<String>()
        val (featureMap, ssl) = features ?: run {
            val f = LinkedHashMap<String, Double>()
            f.putAll(Features.lexical(redacted, psl))
            Features.NETWORK.forEach { f[it] = Double.NaN }
            var sslDetails: Probes.SslDetails? = null
            if (network && probes != null) {
                val hour = 3_600_000L
                val jobs = linkedMapOf(
                    "dns" to cachedAsync("dns:$host", hour) { probes.dns(host) },
                    "whois" to cachedAsync("whois:$reg", hour) { probes.whois(host) },
                    "ssl" to cachedAsync("ssl:$host", hour) { probes.ssl(host) },
                    "content" to scope.async { probes.content(redacted) },
                )
                withTimeoutOrNull(budgetMs) { jobs.values.awaitAll() }
                for ((name, job) in jobs) {
                    if (!job.isCompleted) { partial += name; continue }
                    val r = runCatching { job.getCompleted() }.getOrNull() ?: continue
                    @Suppress("UNCHECKED_CAST")
                    when (name) {
                        "ssl" -> (r as Pair<Map<String, Double>, Probes.SslDetails?>).let { f.putAll(it.first); sslDetails = it.second }
                        else -> f.putAll(r as Map<String, Double>)
                    }
                }
            }
            (f to sslDetails).also { if (partial.isEmpty()) resultCache.put(key, it, 15 * 60_000L) }
        }
        var score = model.score(featureMap)
        val isPopular = reg in popular
        if (isPopular) score = minOf(score, model.popularCap)
        val level = when {
            score >= thresholdHigh -> Level.HIGH
            score >= thresholdMedium -> Level.MEDIUM
            else -> Level.LOW
        }
        val coverage = Features.NETWORK.count { !featureMap[it]!!.isNaN() }.toDouble() / Features.NETWORK.size
        val margin = minOf(kotlin.math.abs(score - thresholdHigh), kotlin.math.abs(score - thresholdMedium))
        val confidence = when {
            margin >= 0.25 && coverage >= 0.5 -> "high"
            margin >= 0.1 -> "medium"
            else -> "low"
        }
        val factors = RiskFactors.of(featureMap, isPopular).toMutableList()
        if (isPopular) factors.add(0, "Popular, well-known website")
        return Analysis(redacted, host, reg, score, level, confidence, featureMap, ssl, factors, partial, isPopular)
    }
}

/** Small thread-safe TTL + LRU cache. */
class TtlCache(private val max: Int) {
    private val map = object : LinkedHashMap<String, Pair<Long, Any>>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Pair<Long, Any>>) = size > max
    }

    @Synchronized fun get(key: String): Any? {
        val e = map[key] ?: return null
        if (e.first < System.currentTimeMillis()) { map.remove(key); return null }
        return e.second
    }

    @Synchronized fun put(key: String, value: Any, ttlMs: Long) {
        map[key] = (System.currentTimeMillis() + ttlMs) to value
    }
}

object RiskFactors {
    fun of(f: Map<String, Double>, popular: Boolean): List<String> {
        fun v(k: String): Double? = f[k]?.takeUnless { it.isNaN() }
        val out = mutableListOf<String>()
        v("domain_age_days")?.let {
            if (it < 30) out += "Very new domain (${it.toInt()} days old)"
            else if (it < 180) out += "Young domain (${it.toInt()} days old)"
        }
        if (v("content_has_login_form") == 1.0 && !popular) out += "Page asks for a password"
        if (v("content_form_action_external") == 1.0) out += "Form sends your data to a different website"
        if (v("ssl_cert_valid") == 0.0) out += "Invalid or missing security certificate"
        if (v("ssl_is_self_signed") == 1.0) out += "Self-signed certificate"
        v("ssl_days_until_expiry")?.let { if (it in 0.0..14.0) out += "Certificate expires soon" }
        if (v("has_ip") == 1.0) out += "Uses an IP address instead of a name"
        if (v("is_shortener") == 1.0) out += "Link shortener hides the real destination"
        if (v("has_at_symbol") == 1.0) out += "'@' in the link can disguise the real site"
        if (v("has_punycode") == 1.0) out += "Look-alike characters in the domain (punycode)"
        if (v("brand_not_in_domain") == 1.0) out += "Brand name used outside its real domain"
        if (v("tld_suspicious") == 1.0) out += "Domain ending often used for scams"
        if (v("is_free_hosting") == 1.0) out += "Hosted on a free site builder / user-content platform"
        if ((v("subdomain_depth") ?: 0.0) >= 3) out += "Deeply nested subdomains"
        if ((v("suspicious_word_count") ?: 0.0) >= 2) out += "Contains phishing words (login, verify, secure...)"
        if (v("has_embedded_url") == 1.0) out += "Another link is hidden inside this link"
        v("content_redirect_count")?.let { if (it >= 2) out += "Redirects ${it.toInt()} times" }
        if (v("content_final_domain_differs") == 1.0) out += "Redirects to a different website"
        if (v("dns_record_exists") == 0.0) out += "Domain does not exist in DNS"
        if (v("has_nonstandard_port") == 1.0) out += "Unusual port number"
        return out
    }
}
