package dev.phishguard.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.double
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.math.exp

/**
 * Gradient-boosted trees exported from XGBoost (scripts/export_mobile.py) followed by the
 * averaged isotonic calibrators of sklearn's CalibratedClassifierCV.
 */
class Model(json: String) {
    private class Tree(
        val left: IntArray, val right: IntArray, val feature: IntArray,
        val value: FloatArray, val defaultLeft: BooleanArray,
    )

    private class Isotonic(val x: DoubleArray, val y: DoubleArray) {
        /** numpy.interp with clipping at both ends. */
        fun apply(v: Double): Double {
            if (v <= x.first()) return y.first()
            if (v >= x.last()) return y.last()
            var lo = 0
            var hi = x.size - 1
            while (hi - lo > 1) {
                val mid = (lo + hi) ushr 1
                if (x[mid] <= v) lo = mid else hi = mid
            }
            val dx = x[hi] - x[lo]
            return if (dx == 0.0) y[hi] else y[lo] + (v - x[lo]) * (y[hi] - y[lo]) / dx
        }
    }

    val featureNames: List<String>
    val thresholdHigh: Double
    val thresholdMedium: Double
    val popularCap: Double
    val meta: JsonObject
    private val trees: List<Tree>
    private val baseMargin: Float
    private val calibrators: List<Isotonic>

    init {
        val doc = Json.parseToJsonElement(json).jsonObject
        featureNames = doc["feature_names"]!!.jsonArray.map { it.jsonPrimitive.content }
        require(featureNames == Features.ALL) { "model feature order does not match app" }
        baseMargin = doc["base_margin"]!!.jsonPrimitive.double.toFloat()
        trees = doc["trees"]!!.jsonArray.map { t ->
            val o = t.jsonObject
            fun ints(k: String) = o[k]!!.jsonArray.map { it.jsonPrimitive.int }.toIntArray()
            Tree(
                ints("left"), ints("right"), ints("feature"),
                o["value"]!!.jsonArray.map { it.jsonPrimitive.double.toFloat() }.toFloatArray(),
                o["defaultLeft"]!!.jsonArray.map { it.jsonPrimitive.int == 1 }.toBooleanArray(),
            )
        }
        calibrators = doc["calibrators"]!!.jsonArray.map { c ->
            val o = c.jsonObject
            Isotonic(
                o["x"]!!.jsonArray.map { it.jsonPrimitive.double }.toDoubleArray(),
                o["y"]!!.jsonArray.map { it.jsonPrimitive.double }.toDoubleArray(),
            )
        }
        val th = doc["thresholds"]!!.jsonObject
        thresholdHigh = th["high"]!!.jsonPrimitive.double
        thresholdMedium = th["medium"]!!.jsonPrimitive.double
        popularCap = doc["popular_cap"]!!.jsonPrimitive.double
        meta = JsonObject(doc.filterKeys { it in setOf("trained_at", "dataset", "metrics") })
    }

    /** Raw XGBoost probability (float32 math, like XGBoost). NaN = missing. */
    fun rawProbability(x: DoubleArray): Float {
        var margin = baseMargin
        for (t in trees) {
            var n = 0
            while (t.left[n] != -1) {
                val v = x[t.feature[n]]
                n = if (v.isNaN()) {
                    if (t.defaultLeft[n]) t.left[n] else t.right[n]
                } else if (v.toFloat() < t.value[n]) t.left[n] else t.right[n]
            }
            margin += t.value[n]
        }
        return 1f / (1f + exp(-margin))
    }

    /** Calibrated phishing probability in [0, 1]. */
    fun score(x: DoubleArray): Double {
        require(x.size == featureNames.size)
        val p = rawProbability(x).toDouble()
        return calibrators.sumOf { it.apply(p) } / calibrators.size
    }

    fun score(features: Map<String, Double>): Double =
        score(DoubleArray(featureNames.size) { features[featureNames[it]] ?: Double.NaN })
}
