package dev.phishguard.data

import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import dev.phishguard.core.Analyzer
import dev.phishguard.core.Model
import dev.phishguard.core.PublicSuffix
import dev.phishguard.core.Urls
import dev.phishguard.net.Probes
import dev.phishguard.ui.GateActivity
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File

/** Process-wide singletons (the model and PSL are loaded once, ~100 ms). */
object AppState {
    @Volatile private var analyzer: Analyzer? = null

    fun analyzer(ctx: Context): Analyzer = analyzer ?: synchronized(this) {
        analyzer ?: run {
            val assets = ctx.applicationContext.assets
            val psl = PublicSuffix(assets.open("psl.txt").bufferedReader().readLines().asSequence())
            val model = Model(assets.open("model.json").bufferedReader().readText())
            val popular = assets.open("popular.txt").bufferedReader().readLines().filter { it.isNotBlank() }.toSet()
            Analyzer(psl, model, popular, Probes(psl)).also { analyzer = it }
        }
    }
}

class Settings(ctx: Context) {
    private val p = ctx.applicationContext.getSharedPreferences("settings", Context.MODE_PRIVATE)

    var browserPackage: String?
        get() = p.getString("browser", null)
        set(v) = p.edit().putString("browser", v).apply()
    var thresholdHigh: Double
        get() = p.getFloat("high", 0.6f).toDouble()
        set(v) = p.edit().putFloat("high", v.toFloat()).apply()
    var thresholdMedium: Double
        get() = p.getFloat("medium", 0.3f).toDouble()
        set(v) = p.edit().putFloat("medium", v.toFloat()).apply()
    var networkChecks: Boolean
        get() = p.getBoolean("network", true)
        set(v) = p.edit().putBoolean("network", v).apply()
    var allowlist: Set<String>
        get() = p.getStringSet("allow", emptySet())!!.toSet()
        set(v) = p.edit().putStringSet("allow", v).apply()

    fun isAllowlisted(host: String) = allowlist.any { host == it || host.endsWith(".$it") }

    companion object {
        private val DOMAIN = Regex("^[a-z0-9.-]+$")
        fun normalizeDomain(raw: String): String? {
            val d = raw.trim().lowercase().removePrefix("*.").trimEnd('.')
                .let { if ("://" in it) Urls.hostname(it) else it }
            return d.takeIf { DOMAIN.matches(it) && '.' in it && it.length <= 253 }
        }
    }
}

@Serializable
data class HistoryEntry(val ts: Long, val host: String, val score: Double, val level: String, val action: String)

/** Local log of checks and decisions. Stores hostnames only, never full URLs. */
class History(ctx: Context) {
    private val file = File(ctx.applicationContext.filesDir, "history.json")
    private val json = Json { ignoreUnknownKeys = true }

    @Synchronized fun all(): List<HistoryEntry> =
        runCatching { json.decodeFromString<List<HistoryEntry>>(file.readText()) }.getOrDefault(emptyList())

    @Synchronized fun add(e: HistoryEntry) {
        val list = (listOf(e) + all()).take(300)
        val tmp = File(file.parentFile, "history.json.tmp")
        tmp.writeText(json.encodeToString(list))
        tmp.renameTo(file)
    }

    @Synchronized fun clear() { file.delete() }
}

/** Hands a URL to the user's real browser without looping back to us. */
object Browsers {
    data class Browser(val pkg: String, val label: String)

    fun list(ctx: Context): List<Browser> {
        val pm = ctx.packageManager
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")).addCategory(Intent.CATEGORY_BROWSABLE)
        val infos = if (Build.VERSION.SDK_INT >= 33) {
            pm.queryIntentActivities(probe, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()))
        } else {
            @Suppress("DEPRECATION") pm.queryIntentActivities(probe, PackageManager.MATCH_ALL)
        }
        return infos.map { it.activityInfo.packageName }.distinct().filter { it != ctx.packageName }
            .map { Browser(it, runCatching { pm.getApplicationLabel(pm.getApplicationInfo(it, 0)).toString() }.getOrDefault(it)) }
    }

    /** Opens the ORIGINAL url (never extras from the incoming intent). */
    fun open(ctx: Context, url: String, settings: Settings) {
        val uri = Uri.parse(url)
        require(uri.scheme == "http" || uri.scheme == "https")
        val installed = list(ctx)
        val pkg = settings.browserPackage?.takeIf { p -> installed.any { it.pkg == p } }
            ?: installed.firstOrNull { it.pkg == "com.android.chrome" }?.pkg
            ?: installed.firstOrNull()?.pkg
        val intent = Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (pkg != null) {
            try {
                ctx.startActivity(Intent(intent).setPackage(pkg)); return
            } catch (_: ActivityNotFoundException) {
            }
        }
        val chooser = Intent.createChooser(intent, "Open with").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            .putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS, arrayOf(ComponentName(ctx, GateActivity::class.java)))
        ctx.startActivity(chooser)
    }
}
