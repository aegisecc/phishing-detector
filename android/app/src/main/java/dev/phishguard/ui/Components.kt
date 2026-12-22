package dev.phishguard.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.GppMaybe
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.phishguard.core.Analysis
import dev.phishguard.core.Level

val Red = Color(0xFFB71C1C)
val Amber = Color(0xFFF9A825)
val Green = Color(0xFF2E7D32)

@Composable
fun PhishTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    MaterialTheme(
        colorScheme = if (dark) darkColorScheme(primary = Color(0xFF90CAF9), error = Color(0xFFEF9A9A))
        else lightColorScheme(primary = Color(0xFF1565C0), error = Red),
        content = content,
    )
}

fun levelColor(l: Level) = when (l) { Level.LOW -> Green; Level.MEDIUM -> Amber; Level.HIGH -> Red }
fun levelLabel(l: Level) = when (l) { Level.LOW -> "Looks safe"; Level.MEDIUM -> "Be careful"; Level.HIGH -> "Likely phishing" }

private fun fmt(v: Double?, suffix: String = "") = if (v == null || v.isNaN()) "unknown" else "${v.toInt()}$suffix"
private fun yesNo(v: Double?) = when (v) { 1.0 -> "yes"; 0.0 -> "no"; else -> "unknown" }

@Composable
fun DetailRows(a: Analysis) {
    val f = a.features
    val rows = listOf(
        "Certificate issuer" to (a.ssl?.issuer?.ifEmpty { null } ?: "unknown"),
        "Certificate expires" to (a.ssl?.expires ?: "unknown"),
        "Certificate valid" to yesNo(f["ssl_cert_valid"]),
        "Domain age" to fmt(f["domain_age_days"], " days"),
        "Domain resolves" to yesNo(f["dns_record_exists"]),
        "Mail server (MX)" to yesNo(f["dns_has_mx"]),
        "Name servers" to fmt(f["dns_ns_count"]),
    )
    Column {
        for ((k, v) in rows) Row(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
            Text(k, Modifier.weight(1f), color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 14.sp)
            Text(v, fontSize = 14.sp)
        }
        if (a.partial.isNotEmpty()) Text(
            "Not finished in time: ${a.partial.joinToString()}", fontSize = 12.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp),
        )
    }
}

@Composable
fun ResultCard(a: Analysis, modifier: Modifier = Modifier) {
    val color = levelColor(a.level)
    Card(modifier.fillMaxWidth(), colors = CardDefaults.cardColors()) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    when (a.level) { Level.LOW -> Icons.Filled.GppGood; Level.MEDIUM -> Icons.Filled.GppMaybe; Level.HIGH -> Icons.Filled.GppBad },
                    contentDescription = null, tint = color, modifier = Modifier.size(40.dp),
                )
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(levelLabel(a.level), fontWeight = FontWeight.Bold, fontSize = 20.sp, color = color)
                    Text(a.hostname, maxLines = 1, overflow = TextOverflow.Ellipsis, fontSize = 14.sp)
                }
                Text("${Math.round(a.score * 100)}%", fontSize = 26.sp, fontWeight = FontWeight.ExtraBold, color = color)
            }
            Text("${a.confidence} confidence", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(10.dp))
            Text("Why", fontWeight = FontWeight.SemiBold)
            (a.riskFactors.ifEmpty { listOf("No warning signs found") }).forEach { Text("• $it", fontSize = 14.sp) }
            Spacer(Modifier.height(10.dp))
            HorizontalDivider()
            Spacer(Modifier.height(8.dp))
            DetailRows(a)
        }
    }
}

/** Full-screen block for high-risk links. "Proceed" needs a second confirmation. */
@Composable
fun WarningScreen(a: Analysis, onLeave: () -> Unit, onProceed: () -> Unit, onTrust: () -> Unit) {
    var confirm by remember { mutableStateOf(false) }
    Box(Modifier.fillMaxSize().background(Red)) {
        Column(
            Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().verticalScroll(rememberScrollState())
                .padding(20.dp),
        ) {
            Icon(Icons.Filled.GppBad, null, tint = Color.White, modifier = Modifier.size(64.dp))
            Spacer(Modifier.height(8.dp))
            Text("Warning: likely phishing", color = Color.White, fontSize = 26.sp, fontWeight = FontWeight.Bold)
            Text("${Math.round(a.score * 100)}% phishing risk", color = Color.White, fontSize = 36.sp, fontWeight = FontWeight.ExtraBold)
            Text(a.hostname, color = Color.White.copy(alpha = 0.9f), fontSize = 15.sp)
            Spacer(Modifier.height(16.dp))
            Card(colors = CardDefaults.cardColors(containerColor = Color.White)) {
                Column(Modifier.padding(16.dp)) {
                    Text("Why", fontWeight = FontWeight.SemiBold, color = Color.Black)
                    (a.riskFactors.ifEmpty { listOf("The model scored this link above your threshold") })
                        .forEach { Text("• $it", color = Color.Black, fontSize = 14.sp) }
                    Spacer(Modifier.height(10.dp))
                    MaterialTheme(colorScheme = lightColorScheme()) { DetailRows(a) }
                }
            }
            Spacer(Modifier.height(20.dp))
            Button(
                onClick = onLeave, modifier = Modifier.fillMaxWidth().height(56.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Color.White, contentColor = Red),
            ) { Text("Leave this page", fontWeight = FontWeight.Bold, fontSize = 17.sp) }
            Spacer(Modifier.height(8.dp))
            OutlinedButton(onClick = { confirm = true }, modifier = Modifier.fillMaxWidth()) {
                Text("Proceed anyway", color = Color.White)
            }
        }
    }
    if (confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text("Open this link anyway?") },
        text = { Text("Never enter passwords, codes or card details on this page. Your choice is logged.") },
        confirmButton = { TextButton(onClick = { confirm = false; onProceed() }) { Text("Open anyway") } },
        dismissButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = { confirm = false; onTrust() }) { Text("Always trust site") }
                TextButton(onClick = { confirm = false }) { Text("Cancel") }
            }
        },
    )
}

@Composable
fun Dot(color: Color) = Box(Modifier.size(12.dp).background(color, CircleShape))
