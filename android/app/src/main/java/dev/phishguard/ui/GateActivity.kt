package dev.phishguard.ui

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import dev.phishguard.core.Analysis
import dev.phishguard.core.Level
import dev.phishguard.core.Urls
import dev.phishguard.data.AppState
import dev.phishguard.data.Browsers
import dev.phishguard.data.History
import dev.phishguard.data.HistoryEntry
import dev.phishguard.data.Settings
import kotlinx.coroutines.launch

/**
 * Receives http/https links opened from other apps (WhatsApp, SMS, mail, ...) when
 * Phish Guard is the default browser or chosen in "Open with". Safe links go straight
 * to the real browser; high-risk links get a full-screen warning first.
 */
class GateActivity : ComponentActivity() {
    private sealed interface UiState {
        data object Checking : UiState
        data class Warn(val a: Analysis) : UiState
        data class Error(val msg: String) : UiState
    }

    private var state by mutableStateOf<UiState>(UiState.Checking)
    private lateinit var url: String

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Tapjacking defence: ignore touches while another app draws over us.
        window.decorView.filterTouchesWhenObscured = true
        val data = intent?.takeIf { it.action == Intent.ACTION_VIEW }?.data
        if (data == null || (data.scheme != "http" && data.scheme != "https")) { finish(); return }
        url = data.toString()
        setContent { PhishTheme { Content() } }
        check()
    }

    private fun check() {
        val settings = Settings(this)
        val history = History(this)
        val host = runCatching { Urls.hostname(url) }.getOrDefault("")
        if (host.isNotEmpty() && settings.isAllowlisted(host)) { forward("trusted"); return }
        lifecycleScope.launch {
            val a = try {
                AppState.analyzer(this@GateActivity).analyze(
                    url, settings.thresholdHigh, settings.thresholdMedium, settings.networkChecks)
            } catch (e: IllegalArgumentException) {
                // Internal / malformed links are not checked: hand them over unchanged.
                forward("unchecked"); return@launch
            }
            history.add(HistoryEntry(System.currentTimeMillis(), a.hostname, a.score, a.level.name, "checked"))
            when (a.level) {
                Level.LOW -> forward("opened")
                Level.MEDIUM -> {
                    Toast.makeText(this@GateActivity,
                        "Phish Guard: be careful on ${a.hostname} (${Math.round(a.score * 100)}% risk)",
                        Toast.LENGTH_LONG).show()
                    forward("opened (caution)")
                }
                Level.HIGH -> state = UiState.Warn(a)
            }
        }
    }

    @Suppress("UNUSED_PARAMETER")
    private fun forward(reason: String) {
        runCatching { Browsers.open(this, url, Settings(this)) }
            .onFailure { state = UiState.Error("No browser found to open the link"); return }
        finish()
    }

    private fun record(a: Analysis, action: String) =
        History(this).add(HistoryEntry(System.currentTimeMillis(), a.hostname, a.score, a.level.name, action))

    @androidx.compose.runtime.Composable
    private fun Content() {
        when (val s = state) {
            UiState.Checking -> Box(Modifier.fillMaxSize().background(Color(0x99000000)), contentAlignment = Alignment.Center) {
                Card(Modifier.padding(32.dp)) {
                    Row(Modifier.padding(20.dp), verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(Modifier.size(28.dp))
                        Spacer(Modifier.width(16.dp))
                        Column {
                            Text("Checking link...")
                            Text(runCatching { Urls.hostname(url) }.getOrDefault(""), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
            is UiState.Warn -> WarningScreen(
                s.a,
                onLeave = { record(s.a, "left"); finish() },
                onProceed = { record(s.a, "proceeded"); forward("proceeded") },
                onTrust = {
                    val st = Settings(this)
                    st.allowlist = st.allowlist + s.a.registeredDomain
                    record(s.a, "trusted"); forward("trusted")
                },
            )
            is UiState.Error -> Box(Modifier.fillMaxSize().background(Color(0x99000000)), contentAlignment = Alignment.Center) {
                Card(Modifier.padding(32.dp)) {
                    Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(s.msg)
                        OutlinedButton(onClick = { finish() }, Modifier.fillMaxWidth()) { Text("Close") }
                    }
                }
            }
        }
    }
}
