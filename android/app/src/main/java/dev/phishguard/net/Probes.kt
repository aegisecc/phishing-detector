package dev.phishguard.net

import dev.phishguard.core.Features
import dev.phishguard.core.Ip
import dev.phishguard.core.PublicSuffix
import dev.phishguard.core.Urls
import org.jsoup.Jsoup
import org.xbill.DNS.ExtendedResolver
import org.xbill.DNS.Lookup
import org.xbill.DNS.Name
import org.xbill.DNS.Resolver
import org.xbill.DNS.ResolverConfig
import org.xbill.DNS.SimpleResolver
import org.xbill.DNS.Type
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.LocalDate
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

private const val NaN = Double.NaN
private const val DAY_MS = 86_400_000L

/** Network feature probes. Semantics follow ml/feature_extraction.py; missing = NaN. */
class Probes(private val psl: PublicSuffix) {

    // ------------------------------------------------------------------ DNS
    private val resolver: Resolver by lazy {
        val servers = try { ResolverConfig.getCurrentConfig().servers() } catch (_: Exception) { emptyList() }
        val r = if (servers.isNullOrEmpty() || servers.all { it.address.isLoopbackAddress }) {
            ExtendedResolver(arrayOf<Resolver>(SimpleResolver("1.1.1.1"), SimpleResolver("8.8.8.8")))
        } else ExtendedResolver()
        r.timeout = Duration.ofSeconds(2)
        r
    }

    private fun lookup(name: String, type: Int): Lookup {
        val l = Lookup(Name.fromString("$name."), type)
        l.setResolver(resolver)
        l.setCache(null)
        l.setSearchPath(*arrayOf<Name>())
        l.run()
        return l
    }

    fun dns(host: String): Map<String, Double> {
        val out = Features.DNS.associateWith { NaN }.toMutableMap()
        if (Ip.isIp(host)) return out
        var l = lookup(host, Type.A)
        if (l.result == Lookup.TYPE_NOT_FOUND || l.result == Lookup.HOST_NOT_FOUND) {
            l = lookup(host, Type.AAAA)
        }
        when (l.result) {
            Lookup.SUCCESSFUL -> {
                out["dns_record_exists"] = 1.0
                out["dns_ttl"] = l.answers.first().ttl.toDouble()
            }
            Lookup.HOST_NOT_FOUND, Lookup.TYPE_NOT_FOUND -> out["dns_record_exists"] = 0.0
            else -> return out
        }
        val reg = psl.registeredDomain(host)
        val mx = lookup(reg, Type.MX)
        out["dns_has_mx"] = when (mx.result) {
            Lookup.SUCCESSFUL -> if (mx.answers.isNotEmpty()) 1.0 else 0.0
            Lookup.HOST_NOT_FOUND, Lookup.TYPE_NOT_FOUND, Lookup.UNRECOVERABLE -> 0.0
            else -> NaN
        }
        val ns = lookup(reg, Type.NS)
        out["dns_ns_count"] = when (ns.result) {
            Lookup.SUCCESSFUL -> ns.answers.size.toDouble()
            Lookup.HOST_NOT_FOUND, Lookup.TYPE_NOT_FOUND, Lookup.UNRECOVERABLE -> 0.0
            else -> NaN
        }
        return out
    }

    // ---------------------------------------------------------------- WHOIS
    private val whoisServers = ConcurrentHashMap<String, String>()
    private val SERVER_RE = Regex("^[a-z0-9.-]+\\.[a-z]{2,}$")

    private fun whoisQuery(server: String, query: String): String {
        Socket().use { s ->
            // WHOIS servers are public infrastructure; still refuse private targets.
            val addr = NetSafe.resolvePublic(server).first()
            s.connect(InetSocketAddress(addr, 43), 3000)
            s.soTimeout = 3000
            s.getOutputStream().write("$query\r\n".toByteArray(Charsets.UTF_8))
            val text = StringBuilder()
            InputStreamReader(s.getInputStream(), Charsets.UTF_8).use { r ->
                val buf = CharArray(4096)
                while (text.length < 200_000) {
                    val n = r.read(buf)
                    if (n < 0) break
                    text.appendRange(buf, 0, n)
                }
            }
            return text.toString()
        }
    }

    private fun referral(text: String): String? =
        Regex("(?im)^\\s*(?:refer|whois|registrar whois server):\\s*(\\S+)").find(text)?.groupValues?.get(1)
            ?.lowercase()?.removePrefix("whois://")?.takeIf { SERVER_RE.matches(it) }

    private val CREATED_RE = Regex(
        "(?im)^\\s*(?:creation date|created|created on|registered on|registration time|" +
            "domain registration date|registered|domain create date|registration date|" +
            "domain name commencement date|record created)\\s*[:.]+\\s*(.+?)\\s*$"
    )

    internal fun parseDate(raw: String): OffsetDateTime? {
        val s = raw.trim().removeSuffix(".").replace(Regex("\\s+\\(.*\\)$"), "")
            .replace(Regex("(?i)^(mon|tue|wed|thu|fri|sat|sun)[a-z]*,?\\s+"), "")
        val iso = Regex("(\\d{4})-(\\d{2})-(\\d{2})").find(s)
        if (iso != null) {
            val (y, m, d) = iso.destructured
            return LocalDate.of(y.toInt(), m.toInt(), d.toInt()).atStartOfDay().atOffset(ZoneOffset.UTC)
        }
        val patterns = listOf("dd-MMM-yyyy", "dd.MM.yyyy", "yyyy.MM.dd", "yyyy/MM/dd", "dd/MM/yyyy",
            "MMMM d yyyy", "MMM d yyyy", "d MMMM yyyy", "d MMM yyyy", "yyyyMMdd")
        val head = s.split(' ', 'T').let { if (it.size >= 3 && it[0].length > 2) it.take(3).joinToString(" ") else it[0] }
        for (p in patterns) for (cand in listOf(s.substringBefore(' '), head, s)) {
            try {
                return LocalDate.parse(cand, DateTimeFormatter.ofPattern(p, Locale.ENGLISH))
                    .atStartOfDay().atOffset(ZoneOffset.UTC)
            } catch (_: Exception) {
            }
        }
        return null
    }

    fun whois(host: String): Map<String, Double> {
        val out = mutableMapOf("domain_age_days" to NaN)
        if (Ip.isIp(host)) return out
        val domain = psl.registeredDomain(host)
        val tld = domain.substringAfterLast('.')
        val server = whoisServers[tld] ?: (referral(whoisQuery("whois.iana.org", tld)) ?: return out)
            .also { whoisServers[tld] = it }
        var text = whoisQuery(server, if (server == "whois.verisign-grs.com") "domain $domain" else domain)
        referral(text)?.takeIf { it != server }?.let { thick ->
            runCatching { whoisQuery(thick, domain) }.getOrNull()?.let { if (CREATED_RE.containsMatchIn(it)) text = it }
        }
        val dates = CREATED_RE.findAll(text).mapNotNull { parseDate(it.groupValues[1]) }.toList()
        val created = dates.minOrNull() ?: return out
        val days = Math.floorDiv(System.currentTimeMillis() - created.toInstant().toEpochMilli(), DAY_MS)
        out["domain_age_days"] = maxOf(0L, days).toDouble()
        return out
    }

    // ------------------------------------------------------------------ SSL
    data class SslDetails(val issuer: String, val expires: String, val verified: Boolean)

    private val trustAll: SSLSocketFactory by lazy {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<X509Certificate>, a: String) {}
            override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        // Only used to READ a certificate that failed validation; no data is ever sent.
        SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(tm), SecureRandom()) }.socketFactory
    }

    private fun grab(host: String, factory: SSLSocketFactory, verifyHost: Boolean): X509Certificate {
        val addr = NetSafe.resolvePublic(host).first()
        val raw = Socket()
        raw.connect(InetSocketAddress(addr, 443), 2500)
        raw.soTimeout = 2500
        (factory.createSocket(raw, host, 443, true) as SSLSocket).use { tls ->
            tls.startHandshake()
            if (verifyHost && !HttpsURLConnection.getDefaultHostnameVerifier().verify(host, tls.session)) {
                throw SSLException("hostname mismatch")
            }
            return tls.session.peerCertificates[0] as X509Certificate
        }
    }

    private fun dnAttr(dn: String, key: String): String? {
        // RFC 2253: split on unescaped commas.
        val parts = mutableListOf<String>()
        val cur = StringBuilder()
        var esc = false
        for (c in dn) {
            if (esc) { cur.append(c); esc = false; continue }
            when (c) {
                '\\' -> esc = true
                ',' -> { parts += cur.toString(); cur.clear() }
                else -> cur.append(c)
            }
        }
        parts += cur.toString()
        return parts.map { it.trim() }.firstOrNull { it.startsWith("$key=", ignoreCase = true) }
            ?.substringAfter('=')?.trim('"')
    }

    fun ssl(host: String): Pair<Map<String, Double>, SslDetails?> {
        val out = Features.SSL.associateWith { NaN }.toMutableMap()
        if (Ip.isIp(host)) return out to null
        val (cert, verified) = try {
            grab(host, SSLSocketFactory.getDefault() as SSLSocketFactory, true) to true
        } catch (e: BlockedDestination) {
            return out to null
        } catch (e: SSLException) {
            try {
                grab(host, trustAll, false) to false
            } catch (e2: Exception) {
                out["ssl_cert_valid"] = 0.0
                return out to null
            }
        } catch (e: Exception) {
            out["ssl_cert_valid"] = 0.0 // 443 closed / TLS impossible
            return out to null
        }
        val now = System.currentTimeMillis()
        val notAfter = cert.notAfter.time
        val notBefore = cert.notBefore.time
        val issuerDn = cert.issuerX500Principal.getName("RFC2253")
        val issuer = dnAttr(issuerDn, "O") ?: dnAttr(issuerDn, "CN") ?: ""
        out["ssl_cert_valid"] = if (verified && now in notBefore..notAfter) 1.0 else 0.0
        out["ssl_days_until_expiry"] = Math.floorDiv(notAfter - now, DAY_MS).toDouble()
        out["ssl_is_self_signed"] = if (cert.issuerX500Principal == cert.subjectX500Principal) 1.0 else 0.0
        out["ssl_cert_age_days"] = maxOf(0L, Math.floorDiv(now - notBefore, DAY_MS)).toDouble()
        out["ssl_issuer_free_ca"] = if (Features.FREE_CAS.any { it in issuer.lowercase() }) 1.0 else 0.0
        val expires = OffsetDateTime.ofInstant(cert.notAfter.toInstant(), ZoneOffset.UTC).toLocalDate().toString()
        return out to SslDetails(issuer, expires, verified)
    }

    // -------------------------------------------------------------- content
    fun content(url: String): Map<String, Double> {
        val out = Features.CONTENT.associateWith { NaN }.toMutableMap()
        val res = try {
            NetSafe.get(Urls.redact(url))
        } catch (e: Exception) {
            return out
        }
        val startReg = psl.registeredDomain(Urls.hostname(url))
        val finalReg = psl.registeredDomain(Urls.hostname(res.finalUrl))
        out["content_redirect_count"] = res.redirects.size.toDouble()
        out["content_final_domain_differs"] = if (startReg != finalReg) 1.0 else 0.0
        val head = String(res.body.copyOfRange(0, minOf(res.body.size, 64)), Charsets.ISO_8859_1).trimStart()
        if ("html" !in res.contentType.lowercase() && !head.startsWith("<")) {
            for (k in listOf("content_has_login_form", "content_form_action_external", "content_external_links",
                "content_external_link_ratio", "content_favicon_mismatch", "content_title_suspicious_words")) out[k] = 0.0
            return out
        }
        val doc = Jsoup.parse(String(res.body, Charsets.UTF_8), res.finalUrl)
        fun extLink(href: String?): Boolean {
            if (href.isNullOrEmpty() || href.startsWith("#") ||
                listOf("javascript:", "mailto:", "tel:", "data:").any { href.startsWith(it) }
            ) return false
            val h = if ("://" in href || href.startsWith("//")) Urls.hostname(href) else ""
            return h.isNotEmpty() && psl.registeredDomain(h) != finalReg
        }
        val links = doc.select("a").map { it.attr("href").takeIf { _ -> it.hasAttr("href") } }
        val external = links.count(::extLink)
        out["content_has_login_form"] = if (doc.select("input").any { it.attr("type").equals("password", true) }) 1.0 else 0.0
        out["content_form_action_external"] = if (doc.select("form").any { extLink(it.attr("action").takeIf { _ -> it.hasAttr("action") }) }) 1.0 else 0.0
        out["content_external_links"] = external.toDouble()
        out["content_external_link_ratio"] = if (links.isEmpty()) 0.0 else external.toDouble() / links.size
        val icon = doc.select("link[rel]").firstOrNull { l -> l.attr("rel").lowercase().split(' ').contains("icon") }
        out["content_favicon_mismatch"] = if (icon != null && extLink(icon.attr("href"))) 1.0 else 0.0
        val title = doc.title().lowercase()
        out["content_title_suspicious_words"] =
            (Features.SUSPICIOUS_WORDS.count { it in title } + Features.BRANDS.count { it in title }).toDouble()
        return out
    }
}
