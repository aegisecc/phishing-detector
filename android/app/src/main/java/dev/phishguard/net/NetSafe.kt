package dev.phishguard.net

import okhttp3.Dns
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit

/**
 * Outbound guard. A link in a phishing SMS can point at 192.168.1.1/reboot or another
 * device on the user's Wi-Fi: the app must never make such a request on its behalf.
 * Names are resolved once, every address must be public, and OkHttp connects to exactly
 * those addresses (no second lookup -> no DNS rebinding). Redirects are followed by hand
 * and each hop is re-checked. Mirrors ml/netsafe.py.
 */
class BlockedDestination(msg: String) : Exception(msg)

object NetSafe {
    const val MAX_BYTES = 512 * 1024
    private val ALLOWED_PORTS = mapOf("http" to 80, "https" to 443)

    fun isPublic(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) return false
        val b = addr.address.map { it.toInt() and 0xff }
        if (addr is Inet4Address) {
            return !(b[0] == 0 || b[0] == 10 || b[0] == 127 || (b[0] == 100 && b[1] in 64..127) ||
                (b[0] == 169 && b[1] == 254) || (b[0] == 172 && b[1] in 16..31) ||
                (b[0] == 192 && b[1] == 168) || (b[0] == 192 && b[1] == 0 && b[2] == 0) ||
                (b[0] == 192 && b[1] == 0 && b[2] == 2) || (b[0] == 198 && b[1] in 18..19) ||
                (b[0] == 198 && b[1] == 51 && b[2] == 100) || (b[0] == 203 && b[1] == 0 && b[2] == 113) ||
                b[0] >= 224)
        }
        if (addr is Inet6Address) {
            if ((b[0] and 0xfe) == 0xfc) return false // fc00::/7 unique local
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8) return false // doc
            if (b[0] == 0x20 && b[1] == 0x02) return false // 6to4
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0 && b[3] == 0) return false // teredo
            // NAT64 (64:ff9b::/96) is how IPv4-only sites look on many mobile networks:
            // judge the embedded IPv4 address.
            val nat64 = listOf(0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0)
            if (b.take(12) == nat64) {
                return isPublic(InetAddress.getByAddress(addr.address.copyOfRange(12, 16)))
            }
            if (b.take(10).all { it == 0 }) return false // ::/80 incl. ::ffff:0:0/96 mapped & compat
        }
        return true
    }

    /** Resolve once; refuse if ANY address is non-public. */
    fun resolvePublic(host: String): List<InetAddress> {
        if (host.isEmpty()) throw BlockedDestination("empty host")
        val all = try {
            InetAddress.getAllByName(host).toList()
        } catch (e: UnknownHostException) {
            throw BlockedDestination("cannot resolve")
        }
        if (all.isEmpty() || !all.all(::isPublic)) throw BlockedDestination("non-public address")
        return all
    }

    private val publicDns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> = try {
            resolvePublic(hostname)
        } catch (e: BlockedDestination) {
            throw UnknownHostException("blocked: ${e.message}")
        }
    }

    val client: OkHttpClient = OkHttpClient.Builder()
        .dns(publicDns)
        .proxy(java.net.Proxy.NO_PROXY) // a proxy would resolve (and reach) internal hosts for us
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .connectTimeout(3, TimeUnit.SECONDS)
        .readTimeout(3, TimeUnit.SECONDS)
        .callTimeout(4, TimeUnit.SECONDS)
        .cookieJar(okhttp3.CookieJar.NO_COOKIES)
        .build()

    data class FetchResult(
        val finalUrl: String, val status: Int, val body: ByteArray,
        val redirects: List<String>, val contentType: String,
    )

    fun checkUrl(url: String): okhttp3.HttpUrl {
        val u = url.toHttpUrlOrNull() ?: throw BlockedDestination("bad url")
        if (ALLOWED_PORTS[u.scheme] != u.port) throw BlockedDestination("non-standard port not fetched")
        return u
    }

    fun get(url: String, maxRedirects: Int = 5): FetchResult {
        val redirects = mutableListOf<String>()
        var current = url
        repeat(maxRedirects + 1) {
            val u = checkUrl(current)
            val req = Request.Builder().url(u)
                .header("User-Agent", "Mozilla/5.0 (compatible; PhishGuard/1.0; +security-scan)")
                .header("Accept", "text/html,*/*;q=0.5")
                .build()
            client.newCall(req).execute().use { resp ->
                if (resp.code in setOf(301, 302, 303, 307, 308)) {
                    val loc = resp.header("Location") ?: return FetchResult(current, resp.code, ByteArray(0), redirects, "")
                    current = u.resolve(loc)?.toString() ?: throw BlockedDestination("bad redirect")
                    redirects += current
                    return@repeat
                }
                val source = resp.body?.source()
                val body = if (source == null) ByteArray(0) else {
                    source.request(MAX_BYTES.toLong())
                    val n = minOf(source.buffer.size, MAX_BYTES.toLong())
                    source.buffer.readByteArray(n)
                }
                return FetchResult(current, resp.code, body, redirects, resp.header("Content-Type") ?: "")
            }
        }
        throw BlockedDestination("too many redirects")
    }
}
