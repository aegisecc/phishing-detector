import { getSettings, normalizeDomain, saveSettings, validateApiUrl } from "./shared.js";

const $ = (id) => document.getElementById(id);

function msg(text, ok = true) {
  $("msg").textContent = text;
  $("msg").className = ok ? "ok" : "error";
}

function syncOutputs() {
  $("highOut").textContent = $("thresholdHigh").value;
  $("medOut").textContent = $("thresholdMedium").value;
}

async function load() {
  const s = await getSettings();
  $("enabled").checked = s.enabled;
  $("apiUrl").value = s.apiUrl;
  $("apiKey").value = s.apiKey;
  $("thresholdHigh").value = s.thresholdHigh;
  $("thresholdMedium").value = s.thresholdMedium;
  $("allowlist").value = s.allowlist.join("\n");
  syncOutputs();
  const { warnLog = [] } = await chrome.storage.local.get("warnLog");
  $("log").replaceChildren(...warnLog.map((w) => {
    const tr = document.createElement("tr");
    for (const v of [new Date(w.ts).toLocaleString(), w.host, `${Math.round(w.score * 100)}%`, w.action]) {
      const td = document.createElement("td");
      td.textContent = v;
      tr.append(td);
    }
    return tr;
  }));
}

$("thresholdHigh").addEventListener("input", syncOutputs);
$("thresholdMedium").addEventListener("input", syncOutputs);

$("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const apiUrl = $("apiUrl").value.trim().replace(/\/+$/, "");
  const err = validateApiUrl(apiUrl);
  if (err) return msg(err, false);
  const high = Number($("thresholdHigh").value);
  const medium = Number($("thresholdMedium").value);
  if (medium >= high) return msg("Caution threshold must be below the block threshold", false);
  const lines = $("allowlist").value.split(/\s+/).filter(Boolean);
  const allowlist = [...new Set(lines.map(normalizeDomain).filter(Boolean))];
  const bad = lines.length - lines.map(normalizeDomain).filter(Boolean).length;
  const apiKey = $("apiKey").value.trim();
  if (apiKey && !/^[A-Za-z0-9_-]{10,200}$/.test(apiKey)) return msg("API key looks malformed", false);
  await saveSettings({
    enabled: $("enabled").checked, apiUrl, apiKey, thresholdHigh: high, thresholdMedium: medium, allowlist,
  });
  $("allowlist").value = allowlist.join("\n");
  msg(bad ? `Saved (${bad} invalid domain entries dropped)` : "Saved");
});

$("test").addEventListener("click", async () => {
  const s = await getSettings();
  try {
    const res = await fetch(new URL("/model/info", s.apiUrl), {
      headers: { Authorization: `Bearer ${s.apiKey}` }, credentials: "omit", cache: "no-store",
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    const p = data.metrics?.test?.precision;
    msg(`Connected - model v${data.version} (${data.algorithm}), test precision ${p?.toFixed(3) ?? "?"}`);
  } catch (e) {
    msg(`Connection failed: ${e.message}`, false);
  }
});

$("clear").addEventListener("click", async () => {
  const all = await chrome.storage.session.get(null);
  await chrome.storage.session.remove(Object.keys(all).filter((k) => k.startsWith("r:")));
  msg("Cache cleared");
});

load();
