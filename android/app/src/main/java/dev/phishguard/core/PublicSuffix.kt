package dev.phishguard.core

import java.net.IDN

/** Port of tldextract 5.x (`include_psl_private_domains=True`, bundled snapshot). */
class PublicSuffix(lines: Sequence<String>) {
    private class Node {
        val matches = HashMap<String, Node>()
        var end = false
        var isPrivate = false
    }

    data class Extract(val subdomain: String, val domain: String, val suffix: String) {
        val topDomainUnderPublicSuffix: String
            get() = if (suffix.isNotEmpty() && domain.isNotEmpty()) "$domain.$suffix" else ""
    }

    private val root = Node()

    init {
        val public = ArrayList<String>()
        val private = ArrayList<String>()
        for (line in lines) {
            if (line.length < 3) continue
            when (line[0]) {
                'P' -> public += line.substring(2)
                'V' -> private += line.substring(2)
            }
        }
        // tldextract adds public (incl. any that also appear as private) first, then private.
        for (s in public) add(s, false)
        for (s in private) add(s, true)
    }

    private fun add(suffix: String, isPrivate: Boolean) {
        var node = root
        for (label in suffix.split('.').asReversed()) node = node.matches.getOrPut(label) { Node() }
        node.end = true
        node.isPrivate = isPrivate
    }

    private fun decodePunycode(label: String): String {
        val lowered = label.lowercase()
        if (lowered.startsWith("xn--")) {
            try {
                return IDN.toUnicode(lowered, IDN.ALLOW_UNASSIGNED).lowercase()
            } catch (_: IllegalArgumentException) {
            }
        }
        return lowered
    }

    /** Returns the index of the first public-suffix label, or null. */
    private fun suffixIndex(labels: List<String>): Int? {
        var node = root
        var suffixIdx = labels.size
        var labelIdx = labels.size
        for (label in labels.asReversed()) {
            val decoded = decodePunycode(label)
            val next = node.matches[decoded]
            if (next != null) {
                labelIdx -= 1
                node = next
                if (node.end) suffixIdx = labelIdx
                continue
            }
            if ("*" in node.matches) {
                return if ("!$decoded" in node.matches) labelIdx else labelIdx - 1
            }
            break
        }
        return if (suffixIdx == labels.size) null else suffixIdx
    }

    /** tldextract's lenient_netloc for a bare hostname. */
    private fun lenientHost(host: String): String {
        val afterUser = host.substringAfterLast('@')
        if (afterUser.startsWith("[")) {
            val close = afterUser.indexOf(']')
            if (close >= 0) return afterUser.substring(0, close + 1)
        }
        return afterUser.substringBefore(':').trim().trimEnd('.', '。', '．', '｡')
    }

    fun extract(host: String): Extract {
        val netloc = lenientHost(host).replace('。', '.').replace('．', '.').replace('｡', '.')
        if (netloc.length >= 4 && netloc.startsWith("[") && netloc.endsWith("]") &&
            Ip.isIpv6(netloc.substring(1, netloc.length - 1))
        ) return Extract("", netloc, "")
        val labels = netloc.split('.')
        val idx = suffixIndex(labels)
        if (idx == null) {
            if (labels.size == 4 && Ip.looksLikeTldextractIpv4(netloc)) return Extract("", netloc, "")
            return Extract(labels.dropLast(1).joinToString("."), labels.last(), "")
        }
        val sub = if (idx >= 2) labels.subList(0, idx - 1).joinToString(".") else ""
        val domain = if (idx > 0) labels[idx - 1] else ""
        return Extract(sub, domain, labels.subList(idx, labels.size).joinToString("."))
    }

    fun registeredDomain(host: String): String = extract(host).topDomainUnderPublicSuffix.ifEmpty { host }
}

object Ip {
    private val TLDX_IPV4 = Regex(
        "^(?:(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\\.){3}(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])$"
    )

    fun looksLikeTldextractIpv4(s: String) = s.isNotEmpty() && s[0].isDigit() && TLDX_IPV4.matches(s)

    /** Python ipaddress.IPv4Address: 4 decimal octets, 0-255, no leading zeros. */
    fun isIpv4(s: String): Boolean {
        val parts = s.split('.')
        if (parts.size != 4) return false
        return parts.all { p ->
            p.isNotEmpty() && p.length <= 3 && p.all { it in '0'..'9' } &&
                !(p.length > 1 && p[0] == '0') && p.toInt() <= 255
        }
    }

    /** Python ipaddress.IPv6Address (scope ids allowed). */
    fun isIpv6(raw: String): Boolean {
        val s = raw.substringBefore('%')
        if (s.isEmpty() || ("%" in raw && raw.substringAfter('%').isEmpty())) return false
        if (s.count { it == ':' } < 2) return false
        var groups = s.split(':').toMutableList()
        var maxGroups = 8
        if (groups.isNotEmpty() && '.' in groups.last()) {
            if (!isIpv4(groups.last())) return false
            groups[groups.size - 1] = "0"; groups.add("0")
        }
        if (groups.size > maxGroups + 1) return false
        val dbl = s.indexOf("::")
        if (dbl >= 0 && s.indexOf("::", dbl + 1) >= 0) return false
        if (dbl < 0) {
            if (groups.size != maxGroups) return false
        } else {
            // leading/trailing "::" produce empty strings that are part of the "::"
            groups = groups.toMutableList()
            if (s.startsWith("::")) groups.removeAt(0)
            if (s.endsWith("::")) groups.removeAt(groups.size - 1)
            val empties = groups.count { it.isEmpty() }
            if (empties != 1) return false
            if (groups.size - 1 >= maxGroups) return false
        }
        return groups.filter { it.isNotEmpty() }.all { g ->
            g.length <= 4 && g.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        }
    }

    fun isIp(host: String): Boolean {
        val h = host.trim('[', ']')
        return isIpv4(h) || isIpv6(h)
    }
}
