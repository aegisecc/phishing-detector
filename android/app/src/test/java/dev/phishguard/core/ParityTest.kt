package dev.phishguard.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.double
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import kotlin.math.abs

/** Kotlin must produce exactly what the Python pipeline the model was trained on produces. */
class ParityTest {
    companion object {
        private val assets = File("src/main/assets")
        val psl by lazy { PublicSuffix(File(assets, "psl.txt").readLines(Charsets.UTF_8).asSequence()) }
        val model by lazy { Model(File(assets, "model.json").readText()) }
        fun resource(name: String) = ParityTest::class.java.getResource("/$name")!!.readText(Charsets.UTF_8)
    }

    @Test
    fun urlNormalizationRedactionAndHostMatchPython() {
        val cases = Json.parseToJsonElement(resource("lexical_parity.json")).jsonArray
        val failures = mutableListOf<String>()
        for (c in cases) {
            val o = c.jsonObject
            val url = o["url"]!!.jsonPrimitive.content
            fun chk(name: String, actual: String) {
                val exp = o[name]!!.jsonPrimitive.content
                if (exp != actual) failures += "$name($url): expected <$exp> got <$actual>"
            }
            chk("normalized", Urls.normalize(url))
            chk("redacted", Urls.redact(url))
            chk("hostname", Urls.hostname(url))
            chk("registered_domain", psl.registeredDomain(Urls.hostname(url)))
        }
        assertTrue(failures.take(15).joinToString("\n") + "\n(${failures.size} total)", failures.isEmpty())
    }

    @Test
    fun lexicalFeaturesMatchPython() {
        val cases = Json.parseToJsonElement(resource("lexical_parity.json")).jsonArray
        val failures = mutableListOf<String>()
        for (c in cases) {
            val o = c.jsonObject
            val url = o["url"]!!.jsonPrimitive.content
            val expected = o["features"]!!.jsonObject
            val actual = Features.lexical(url, psl)
            assertEquals(Features.LEXICAL, actual.keys.toList())
            for ((k, v) in expected) {
                val e = v.jsonPrimitive.double
                val a = actual[k]!!
                if (abs(e - a) > 1e-9) failures += "$k($url): expected $e got $a"
            }
        }
        assertTrue(failures.take(15).joinToString("\n") + "\n(${failures.size} total)", failures.isEmpty())
    }

    @Test
    fun modelScoresMatchPython() {
        val vectors = Json.parseToJsonElement(resource("model_parity.json")).jsonArray
        var maxErr = 0.0
        for (v in vectors) {
            val o = v.jsonObject
            val x = o["x"]!!.jsonArray.map { if (it is JsonNull) Double.NaN else it.jsonPrimitive.double }.toDoubleArray()
            val err = abs(model.score(x) - o["p"]!!.jsonPrimitive.double)
            maxErr = maxOf(maxErr, err)
        }
        assertTrue("max score error $maxErr", maxErr < 1e-3)
    }

    @Test
    fun knownUrlsScoreSensibly() {
        fun s(u: String) = model.score(Features.lexical(u, psl))
        assertTrue(s("http://paypal-account-verify-secure7.xyz/webscr/login/verify.php?cmd=_login") > 0.6)
        assertTrue(s("https://en.wikipedia.org/wiki/Phishing") < 0.3)
    }
}
