package dev.phishguard.ui

import android.app.role.RoleManager
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.provider.Settings as AndroidSettings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.phishguard.core.Analysis
import dev.phishguard.core.Level
import dev.phishguard.data.AppState
import dev.phishguard.data.Browsers
import dev.phishguard.data.History
import dev.phishguard.data.HistoryEntry
import dev.phishguard.data.Settings
import kotlinx.coroutines.launch
import kotlinx.serialization.json.double
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.text.DateFormat
import java.util.Date

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.decorView.filterTouchesWhenObscured = true
        val shared = sharedUrl(intent)
        setContent { PhishTheme { App(shared) } }
    }

    companion object {
        private val URL_RE = Regex("""(?i)\bhttps?://[^\s<>"']+""")
        private val BARE_RE = Regex("""(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>"']*)?""")

        /** First link in shared text (Intent.ACTION_SEND). */
        fun sharedUrl(intent: Intent?): String? {
            if (intent?.action != Intent.ACTION_SEND) return null
            val text = intent.getStringExtra(Intent.EXTRA_TEXT)?.take(10_000) ?: return null
            return URL_RE.find(text)?.value?.trimEnd('.', ',', ')', ']')
                ?: BARE_RE.find(text)?.value?.trimEnd('.', ',', ')', ']')
        }
    }
}

fun isDefaultBrowser(ctx: Context): Boolean = if (Build.VERSION.SDK_INT >= 29) {
    ctx.getSystemService(RoleManager::class.java).isRoleHeld(RoleManager.ROLE_BROWSER)
} else false

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun App(shared: String?) {
    var tab by remember { mutableIntStateOf(0) }
    Scaffold(
        topBar = { TopAppBar(title = { Text("Phish Guard") }) },
        bottomBar = {
            NavigationBar {
                listOf("Check" to Icons.Filled.Search, "History" to Icons.Filled.History, "Settings" to Icons.Filled.Settings)
                    .forEachIndexed { i, (label, icon) ->
                        NavigationBarItem(selected = tab == i, onClick = { tab = i },
                            icon = { Icon(icon, null) }, label = { Text(label) })
                    }
            }
        },
    ) { pad ->
        Column(Modifier.padding(pad).fillMaxSize()) {
            when (tab) {
                0 -> CheckTab(shared)
                1 -> HistoryTab()
                else -> SettingsTab()
            }
        }
    }
}

@Composable
fun ProtectionCard() {
    val ctx = LocalContext.current
    var isDefault by remember { mutableStateOf(isDefaultBrowser(ctx)) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        isDefault = isDefaultBrowser(ctx)
    }
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(
        containerColor = if (isDefault) Green.copy(alpha = 0.15f) else Amber.copy(alpha = 0.2f))) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Dot(if (isDefault) Green else Amber)
                Spacer(Modifier.width(8.dp))
                Text(if (isDefault) "Protection on" else "Protection off", fontWeight = FontWeight.Bold)
            }
            Text(
                if (isDefault) "Links you open from WhatsApp, SMS, email and other apps are checked first, then opened in your browser."
                else "Make Phish Guard your default browser app so links from other apps are checked before they open. Your real browser still opens them.",
                fontSize = 14.sp,
            )
            if (!isDefault) {
                Spacer(Modifier.height(8.dp))
                Button(onClick = {
                    val intent = if (Build.VERSION.SDK_INT >= 29) {
                        val rm = ctx.getSystemService(RoleManager::class.java)
                        if (rm.isRoleAvailable(RoleManager.ROLE_BROWSER)) rm.createRequestRoleIntent(RoleManager.ROLE_BROWSER) else null
                    } else null
                    launcher.launch(intent ?: Intent(AndroidSettings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
                }) { Text("Turn on protection") }
            }
        }
    }
}

@Composable
fun CheckTab(shared: String?) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val settings = remember { Settings(ctx) }
    var input by remember { mutableStateOf(shared ?: "") }
    var busy by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<Analysis?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var checkedUrl by remember { mutableStateOf("") }

    fun run() {
        val u = input.trim()
        if (u.isEmpty()) return
        busy = true; error = null; result = null
        scope.launch {
            try {
                val a = AppState.analyzer(ctx).analyze(u, settings.thresholdHigh, settings.thresholdMedium, settings.networkChecks)
                result = a; checkedUrl = u
                History(ctx).add(HistoryEntry(System.currentTimeMillis(), a.hostname, a.score, a.level.name, "manual check"))
            } catch (e: IllegalArgumentException) {
                error = e.message ?: "Not a valid link"
            } finally {
                busy = false
            }
        }
    }
    LaunchedEffect(shared) { if (shared != null) run() }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ProtectionCard()
        OutlinedTextField(
            value = input, onValueChange = { input = it.take(2048) }, modifier = Modifier.fillMaxWidth(),
            label = { Text("Link to check") }, singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Go),
            keyboardActions = KeyboardActions(onGo = { run() }),
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { run() }, enabled = !busy) { Text("Check") }
            OutlinedButton(onClick = {
                val cm = ctx.getSystemService(ClipboardManager::class.java)
                cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.let {
                    input = MainActivity.sharedUrl(Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_TEXT, it)) ?: it.take(2048)
                    run()
                }
            }, enabled = !busy) { Text("Paste & check") }
        }
        if (busy) Row(verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator(Modifier.padding(end = 12.dp)); Text("Checking DNS, certificate, domain age and page...")
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        result?.let { a ->
            ResultCard(a)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (a.level == Level.HIGH) {
                    OutlinedButton(onClick = { Browsers.open(ctx, dev.phishguard.core.Urls.normalize(checkedUrl), settings) }) {
                        Text("Open anyway", color = Red)
                    }
                } else {
                    Button(onClick = { Browsers.open(ctx, dev.phishguard.core.Urls.normalize(checkedUrl), settings) }) { Text("Open in browser") }
                }
                TextButton(onClick = {
                    settings.allowlist = settings.allowlist + a.registeredDomain
                }) { Text("Trust ${a.registeredDomain}") }
            }
        }
        Text("Checks run on this phone. Links are never sent to any Phish Guard server; the only " +
            "traffic is the DNS, WHOIS and HTTPS requests to the site being checked.",
            fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
fun HistoryTab() {
    val ctx = LocalContext.current
    val history = remember { History(ctx) }
    var items by remember { mutableStateOf(history.all()) }
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("${items.size} entries (hostnames only)", Modifier.weight(1f))
            IconButton(onClick = { history.clear(); items = emptyList() }) { Icon(Icons.Filled.Delete, "Clear history") }
        }
        HorizontalDivider()
        LazyColumn {
            items(items) { e ->
                val level = runCatching { Level.valueOf(e.level) }.getOrDefault(Level.LOW)
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Dot(levelColor(level))
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(e.host, fontWeight = FontWeight.Medium, maxLines = 1)
                        Text("${e.action} · ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(e.ts))}",
                            fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Text("${Math.round(e.score * 100)}%", fontWeight = FontWeight.Bold, color = levelColor(level))
                }
                HorizontalDivider()
            }
        }
    }
}

@Composable
fun SettingsTab() {
    val ctx = LocalContext.current
    val s = remember { Settings(ctx) }
    val browsers = remember { Browsers.list(ctx) }
    var browser by remember { mutableStateOf(s.browserPackage) }
    var high by remember { mutableStateOf(s.thresholdHigh.toFloat()) }
    var network by remember { mutableStateOf(s.networkChecks) }
    var allow by remember { mutableStateOf(s.allowlist.sorted()) }
    var newDomain by remember { mutableStateOf("") }
    val meta = remember { AppState.analyzer(ctx).model.meta }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Open safe links with", fontWeight = FontWeight.Bold)
        if (browsers.isEmpty()) Text("No other browser installed.")
        browsers.forEach { b ->
            Row(Modifier.fillMaxWidth().selectable(selected = browser == b.pkg, onClick = {
                browser = b.pkg; s.browserPackage = b.pkg
            }), verticalAlignment = Alignment.CenterVertically) {
                RadioButton(selected = browser == b.pkg || (browser == null && b.pkg == "com.android.chrome"), onClick = null)
                Text(b.label)
            }
        }
        HorizontalDivider()
        Text("Sensitivity", fontWeight = FontWeight.Bold)
        Text("Full-screen warning at ${Math.round(high * 100)}% risk or more. Higher = fewer false alarms, but misses more.",
            fontSize = 14.sp)
        Slider(value = high, onValueChange = { high = (Math.round(it * 20) / 20f) }, valueRange = 0.4f..0.95f,
            onValueChangeFinished = {
                s.thresholdHigh = high.toDouble()
                s.thresholdMedium = minOf(s.thresholdMedium, high - 0.1)
            })
        HorizontalDivider()
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Network checks", fontWeight = FontWeight.Bold)
                Text("DNS, domain age, certificate and page content. Off = link text only (instant, no traffic).", fontSize = 14.sp)
            }
            Switch(checked = network, onCheckedChange = { network = it; s.networkChecks = it })
        }
        HorizontalDivider()
        Text("Trusted sites", fontWeight = FontWeight.Bold)
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(newDomain, { newDomain = it.take(253) }, Modifier.weight(1f), singleLine = true,
                label = { Text("example.com") })
            TextButton(onClick = {
                Settings.normalizeDomain(newDomain)?.let { s.allowlist = s.allowlist + it; allow = s.allowlist.sorted(); newDomain = "" }
            }) { Text("Add") }
        }
        allow.forEach { d ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(d, Modifier.weight(1f))
                IconButton(onClick = { s.allowlist = s.allowlist - d; allow = s.allowlist.sorted() }) { Icon(Icons.Filled.Delete, "Remove $d") }
            }
        }
        HorizontalDivider()
        Text("About the model", fontWeight = FontWeight.Bold)
        val m = meta["metrics"]?.jsonObject?.get("0.6")?.jsonObject
        if (m != null) {
            fun pct(k: String) = "%.1f%%".format(m[k]!!.jsonPrimitive.double * 100)
            Text("On held-out websites it never saw: catches ${pct("recall")} of phishing links; " +
                "${pct("precision")} of its red warnings are real phishing; false alarm on ${pct("long_tail_false_positive_rate")} of lesser-known legitimate sites.",
                fontSize = 14.sp)
        }
        Text("Trained ${meta["trained_at"]?.jsonPrimitive?.content?.take(10)} on PhishTank, OpenPhish and crawled legitimate sites. Runs fully on this phone.",
            fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
