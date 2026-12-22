package dev.phishguard.core

import dev.phishguard.net.BlockedDestination
import dev.phishguard.net.NetSafe
import dev.phishguard.net.Probes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class SecurityTest {
    private fun ip(s: String) = InetAddress.getByName(s) // literals only: no DNS

    @Test
    fun privateAddressesAreNotPublic() {
        for (a in listOf("127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "169.254.169.254",
            "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd00::1", "::ffff:192.168.1.1",
            "64:ff9b::c0a8:0101", "2002::1", "2001:db8::1")) {
            assertFalse(a, NetSafe.isPublic(ip(a)))
        }
        for (a in listOf("8.8.8.8", "1.1.1.1", "2606:4700::1111", "64:ff9b::808:808")) {
            assertTrue(a, NetSafe.isPublic(ip(a)))
        }
    }

    @Test
    fun guardedFetchRefusesInternalTargets() {
        for (u in listOf("http://127.0.0.1/", "http://localhost/", "http://[::1]/", "http://10.0.0.1/",
            "http://example.com:8080/", "ftp://example.com/")) {
            assertThrows(u, Exception::class.java) { NetSafe.get(u) }
        }
        assertThrows(BlockedDestination::class.java) { NetSafe.resolvePublic("localhost") }
    }

    @Test
    fun validateRejectsBadLinks() {
        for (u in listOf("ftp://example.com", "javascript:alert(1)", "http://127.0.0.1/admin", "http://192.168.1.1/",
            "http://intranet/", "http://printer.local/", "https://a.com/\r\nx", "http://a.com:99999/", "",
            "https://a.com/" + "x".repeat(3000))) {
            assertThrows(u, IllegalArgumentException::class.java) { validateUrl(u) }
        }
        assertEquals("http://example.com/a", validateUrl("example.com/a"))
    }

    @Test
    fun redactionRemovesSecrets() {
        val r = Urls.redact("https://bob:pw123@bank.example/reset?token=SECRET99&e=me%40x.com#frag")
        assertFalse("SECRET99" in r || "pw123" in r || "#frag" in r || "me%40x" in r)
        assertEquals(Urls.redact(r), r)
    }

    @Test
    fun whoisDatesParse() {
        val p = Probes(ParityTest.psl)
        for (s in listOf("1997-09-15T04:00:00Z", "15-Sep-1997", "1997.09.15", "1997/09/15", "15.09.1997",
            "1997-09-15 04:00:00+00", "Mon Sep 15 1997", "19970915")) {
            assertNotNull(s, p.parseDate(s)?.takeIf { it.year == 1997 })
        }
    }
}
