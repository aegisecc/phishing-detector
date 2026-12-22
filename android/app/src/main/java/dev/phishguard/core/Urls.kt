package dev.phishguard.core

import java.net.IDN

/**
 * Faithful port of the URL handling in ml/feature_extraction.py (which uses Python's
 * urllib.parse). The model was trained on features computed by that code, so every
 * difference here would be train/serve skew. Verified by LexicalParityTest against
 * vectors exported from Python.
 */
class InvalidUrlException(message: String) : IllegalArgumentException(message)

/** Equivalent of Python's urllib.parse.SplitResult. */
data class SplitUrl(
    val scheme: String,
    val netloc: String,
    val path: String,
    val query: String,
    val fragment: String,
) {
    private val hostinfo: String get() = netloc.substringAfterLast('@', netloc)

    /** Python SplitResult.hostname: lowercase, brackets removed, null when empty. */
    val hostname: String?
        get() {
            val h = if ('[' in hostinfo) hostinfo.substringAfter('[').substringBefore(']')
            else hostinfo.substringBefore(':')
            return h.ifEmpty { null }?.lowercase()
        }

    /** Python SplitResult.port: null when absent; throws InvalidUrlException like ValueError. */
    val port: Int?
        get() {
            val raw = if ('[' in hostinfo) hostinfo.substringAfter('[').substringAfter(']', "").let {
                if (':' in it) it.substringAfter(':') else ""
            } else if (':' in hostinfo) hostinfo.substringAfter(':') else ""
            if (raw.isEmpty()) return null
            if (!raw.all { it in '0'..'9' }) throw InvalidUrlException("bad port")
            val n = raw.toBigInteger()
            if (n > 65535.toBigInteger()) throw InvalidUrlException("port out of range")
            return n.toInt()
        }

    /** Python urlunsplit. */
    fun unsplit(): String {
        var url = path
        if (netloc.isNotEmpty()) {
            if (url.isNotEmpty() && !url.startsWith("/")) url = "/$url"
            url = "//$netloc$url"
        }
        if (scheme.isNotEmpty()) url = "$scheme:$url"
        if (query.isNotEmpty()) url = "$url?$query"
        if (fragment.isNotEmpty()) url = "$url#$fragment"
        return url
    }
}

object Urls {
    private val SCHEME_CHARS = (('a'..'z') + ('A'..'Z') + ('0'..'9') + listOf('+', '-', '.')).toSet()
    private val HAS_SCHEME = Regex("^[a-zA-Z][a-zA-Z0-9+.-]*://")

    /** Python urllib.parse.urlsplit (3.12+ semantics) for the cases we use. */
    fun split(input: String): SplitUrl {
        var url = input.trimStart { it <= ' ' }.replace("\t", "").replace("\r", "").replace("\n", "")
        var scheme = ""
        val i = url.indexOf(':')
        if (i > 0 && url[0].code < 128 && url[0].isLetter() && url.substring(0, i).all { it in SCHEME_CHARS }) {
            scheme = url.substring(0, i).lowercase()
            url = url.substring(i + 1)
        }
        var netloc = ""
        if (url.startsWith("//")) {
            var end = url.length
            for (c in "/?#") {
                val w = url.indexOf(c, 2)
                if (w >= 0) end = minOf(end, w)
            }
            netloc = url.substring(2, end)
            url = url.substring(end)
            if (('[' in netloc) != (']' in netloc)) throw InvalidUrlException("Invalid IPv6 URL")
        }
        var fragment = ""
        val h = url.indexOf('#')
        if (h >= 0) { fragment = url.substring(h + 1); url = url.substring(0, h) }
        var query = ""
        val q = url.indexOf('?')
        if (q >= 0) { query = url.substring(q + 1); url = url.substring(0, q) }
        return SplitUrl(scheme, netloc, url, query, fragment)
    }

    /** UTF-8 percent-encode every run of characters outside printable ASCII (0x21-0x7e). */
    fun pctNonAscii(text: String): String {
        val sb = StringBuilder(text.length)
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            val n = Character.charCount(cp)
            if (cp in 0x21..0x7e) sb.appendCodePoint(cp)
            else for (b in String(Character.toChars(cp)).toByteArray(Charsets.UTF_8)) {
                sb.append('%').append("%02X".format(b.toInt() and 0xff))
            }
            i += n
        }
        return sb.toString()
    }

    /** Python's `host.encode("idna")` (IDNA 2003) with its ASCII fast path; null on UnicodeError. */
    fun idnaHost(host: String): String? {
        if (host.all { it.code < 128 }) {
            val labels = host.split('.')
            for (l in labels.dropLast(1)) if (l.isEmpty() || l.length >= 64) return null
            if (labels.last().length >= 64) return null
            return host
        }
        return try {
            IDN.toASCII(host)
        } catch (e: IllegalArgumentException) {
            null
        }
    }

    fun normalize(raw: String): String {
        var url = raw.trim()
        if (!HAS_SCHEME.containsMatchIn(url)) url = "http://$url"
        val p = split(url)
        val at = p.netloc.lastIndexOf('@')
        val userinfo = if (at >= 0) p.netloc.substring(0, at) else ""
        var hostport = if (at >= 0) p.netloc.substring(at + 1) else p.netloc
        hostport = if (hostport.startsWith("[")) hostport.lowercase() else {
            val colon = hostport.lastIndexOf(':')
            val host = if (colon >= 0) hostport.substring(0, colon) else hostport
            val port = if (colon >= 0) hostport.substring(colon) else ""
            val h = host.lowercase().trimEnd('.')
            (idnaHost(h) ?: h) + port
        }
        val netloc = (if (at >= 0) pctNonAscii(userinfo) + "@" else "") + hostport
        return SplitUrl(p.scheme.lowercase(), netloc, pctNonAscii(p.path), pctNonAscii(p.query),
            pctNonAscii(p.fragment)).unsplit()
    }

    /** Python `_shape`: letters -> 'a', numerics -> '0', everything else kept. */
    fun shape(text: String): String {
        val sb = StringBuilder(text.length)
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            i += Character.charCount(cp)
            when {
                Character.isLetter(cp) -> sb.append('a')
                Character.getType(cp).let {
                    it == Character.DECIMAL_DIGIT_NUMBER.toInt() || it == Character.LETTER_NUMBER.toInt() ||
                        it == Character.OTHER_NUMBER.toInt()
                } -> sb.append('0')
                else -> sb.appendCodePoint(cp)
            }
        }
        return sb.toString()
    }

    /** Shape-preserving redaction: query/userinfo -> a/0, fragment dropped. */
    fun redact(url: String): String {
        val p = split(normalize(url))
        var netloc = p.netloc
        val at = netloc.lastIndexOf('@')
        if (at >= 0) netloc = shape(netloc.substring(0, at)) + "@" + netloc.substring(at + 1)
        return SplitUrl(p.scheme.lowercase(), netloc, p.path, shape(p.query), "").unsplit()
    }

    fun hostname(url: String): String {
        val host = (split(normalize(url)).hostname ?: "").trimEnd('.').lowercase()
        return idnaHost(host) ?: host
    }

    /** Python `str.count` (non-overlapping). */
    fun countOf(haystack: String, needle: String): Int {
        if (needle.isEmpty()) return haystack.length + 1
        var n = 0
        var i = haystack.indexOf(needle)
        while (i >= 0) { n++; i = haystack.indexOf(needle, i + needle.length) }
        return n
    }
}
