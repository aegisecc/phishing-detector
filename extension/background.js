// Phish Guard service worker.
import {
  getSettings, isAllowlisted, isAnalyzable, redactUrl, riskLevel, sha256Hex, saveSettings,
  normalizeDomain,
} from "./shared.js";

const CACHE_TTL_MS = 60 * 60 * 1000;
const REQUEST_TIMEOUT_MS = 6000;
const WARN_LOG_MAX = 200;

const ICONS = Object.fromEntries(["green", "yellow", "red", "grey"].map((c) => [c, {
  16: `icons/${c}-16.png`, 32: `icons/${c}-32.png`, 48: `icons/${c}-48.png`, 128: `icons/${c}-128.png`,
}]));

// ---- per-tab state (session storage survives service-worker restarts) -------
const tabKey = (tabId) => `tab:${tabId}`;
async function getTab(tabId) {
  return (await chrome.storage.session.get(tabKey(tabId)))[tabKey(tabId)] || null;
}
async function setTab(tabId, state) {
  await chrome.storage.session.set({ [tabKey(tabId)]: state });
}
chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove(tabKey(tabId)));

async function setIndicator(tabId, level) {
  const color = { low: "green", medium: "yellow", high: "red" }[level] || "grey";
  try {
    await chrome.action.setIcon({ tabId, path: ICONS[color] });
    const text = { medium: "!", high: "!!" }[level] || (level === "error" ? "?" : "");
    await chrome.action.setBadgeText({ tabId, text });
    await chrome.action.setBadgeBackgroundColor({
      tabId, color: level === "high" ? "#c62828" : level === "medium" ? "#f9a825" : "#757575",
    });
  } catch { /* tab closed */ }
}

// ---- analysis cache (keyed by hash of the redacted URL, never the URL) -------
async function cacheGet(hash) {
  const key = `r:${hash}`;
  const hit = (await chrome.storage.session.get(key))[key];
  if (hit && Date.now() - hit.ts < CACHE_TTL_MS) return hit.result;
  return null;
}
async function cachePut(hash, result) {
  try {
    await chrome.storage.session.set({ [`r:${hash}`]: { ts: Date.now(), result } });
  } catch {
    // Session quota (10 MB) exhausted: drop all cached results and move on.
    const all = await chrome.storage.session.get(null);
    await chrome.storage.session.remove(Object.keys(all).filter((k) => k.startsWith("r:")));
  }
}

async function callApi(path, body, settings) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(new URL(path, settings.apiUrl), {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${settings.apiKey}` },
      body: JSON.stringify(body),
      signal: ctrl.signal,
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  } finally {
    clearTimeout(timer);
  }
}

// Only keep fields we display; never trust/forward anything else from the API.
function sanitizeResult(r) {
  const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
  const str = (v, max = 300) => (typeof v === "string" ? v.slice(0, max) : null);
  const f = r.features || {};
  return {
    risk_score: Math.min(1, Math.max(0, num(r.risk_score) ?? 0)),
    classification: str(r.classification, 20),
    confidence: str(r.confidence, 10),
    hostname: str(r.hostname, 253),
    risk_factors: Array.isArray(r.risk_factors) ? r.risk_factors.slice(0, 20).map((x) => str(x)) : [],
    recommendation: str(r.recommendation),
    ssl: {
      issuer: str(r.ssl_details?.issuer, 120),
      expires: str(r.ssl_details?.expires, 20),
      valid: num(f.ssl?.ssl_cert_valid),
      days_until_expiry: num(f.ssl?.ssl_days_until_expiry),
    },
    dns: {
      domain_age_days: num(f.whois?.domain_age_days),
      record_exists: num(f.dns?.dns_record_exists),
      has_mx: num(f.dns?.dns_has_mx),
      ns_count: num(f.dns?.dns_ns_count),
    },
    model_version: num(r.model_version),
  };
}

async function analyzeUrl(href, settings, { force = false } = {}) {
  const redacted = redactUrl(href);
  const hash = await sha256Hex(redacted);
  if (!force) {
    const hit = await cacheGet(hash);
    if (hit) return hit;
  }
  const result = sanitizeResult(await callApi("/analyze", { url: redacted }, settings));
  await cachePut(hash, result);
  return result;
}

async function showWarning(tabId, documentId, result) {
  const target = documentId ? { tabId, documentIds: [documentId] } : { tabId, frameIds: [0] };
  await chrome.scripting.executeScript({ target, files: ["content.js"] });
  await chrome.tabs.sendMessage(tabId, { type: "phishguard:show", result },
    documentId ? { documentId } : { frameId: 0 });
}

async function handleNavigation(tabId, url, documentId, { force = false } = {}) {
  const settings = await getSettings();
  const base = { url, documentId, status: "skipped", result: null, error: null, warned: false };
  if (!settings.enabled || !isAnalyzable(url)) {
    await setTab(tabId, base);
    return setIndicator(tabId, "none");
  }
  const host = new URL(url).hostname;
  if (isAllowlisted(host, settings.allowlist)) {
    await setTab(tabId, { ...base, status: "allowlisted" });
    return setIndicator(tabId, "low");
  }
  const prior = await getTab(tabId);
  const bypassed = prior?.bypass?.includes(host) ? prior.bypass : [];
  if (!settings.apiKey) {
    await setTab(tabId, { ...base, status: "error", error: "API key not set - open the options page" });
    return setIndicator(tabId, "error");
  }
  await setTab(tabId, { ...base, status: "pending", bypass: bypassed });
  let result;
  try {
    result = await analyzeUrl(url, settings, { force });
  } catch (e) {
    const current = await getTab(tabId);
    if (current?.url === url) {
      await setTab(tabId, { ...current, status: "error", error: String(e.message || e) });
      await setIndicator(tabId, "error");
    }
    return;
  }
  const current = await getTab(tabId);
  if (!current || current.url !== url) return; // user navigated away meanwhile
  const level = riskLevel(result.risk_score, settings);
  await setTab(tabId, { ...current, status: "done", result, level });
  await setIndicator(tabId, level);
  if (level === "high" && !bypassed.includes(host)) {
    try {
      await showWarning(tabId, documentId, result);
      await setTab(tabId, { ...(await getTab(tabId)), warned: true });
    } catch {
      // Document not ready yet; onDOMContentLoaded retries.
    }
  }
}

chrome.webNavigation.onCommitted.addListener((d) => {
  if (d.frameId !== 0) return;
  handleNavigation(d.tabId, d.url, d.documentId);
});

chrome.webNavigation.onDOMContentLoaded.addListener(async (d) => {
  if (d.frameId !== 0) return;
  const st = await getTab(d.tabId);
  if (st?.status === "done" && st.level === "high" && !st.warned && st.url === d.url) {
    const host = new URL(d.url).hostname;
    if (st.bypass?.includes(host)) return;
    try {
      await showWarning(d.tabId, d.documentId, st.result);
      await setTab(d.tabId, { ...st, warned: true });
    } catch { /* restricted page */ }
  }
});

// SPA route changes (pushState) change the URL without a new document.
chrome.webNavigation.onHistoryStateUpdated.addListener((d) => {
  if (d.frameId !== 0) return;
  handleNavigation(d.tabId, d.url, d.documentId);
});

async function logWarning(entry) {
  const { warnLog = [] } = await chrome.storage.local.get("warnLog");
  warnLog.unshift(entry);
  await chrome.storage.local.set({ warnLog: warnLog.slice(0, WARN_LOG_MAX) });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || typeof msg?.type !== "string") return false;
  const fromContent = Boolean(sender.tab);
  (async () => {
    if (fromContent) {
      if (sender.frameId !== 0) return { ok: false };
      const tabId = sender.tab.id;
      const st = await getTab(tabId);
      if (!st?.result) return { ok: false };
      const host = new URL(st.url).hostname;
      if (msg.type === "phishguard:leave") {
        await logWarning({ ts: Date.now(), host, score: st.result.risk_score, action: "left" });
        try { await chrome.tabs.goBack(tabId); }
        catch { await chrome.tabs.update(tabId, { url: "chrome://newtab/" }); }
        return { ok: true };
      }
      if (msg.type === "phishguard:proceed") {
        await logWarning({ ts: Date.now(), host, score: st.result.risk_score, action: "proceeded" });
        console.warn(`[Phish Guard] user proceeded to high-risk host ${host}`);
        await setTab(tabId, { ...st, bypass: [...new Set([...(st.bypass || []), host])] });
        return { ok: true };
      }
      return { ok: false };
    }
    // Messages from our own extension pages (popup / options).
    if (msg.type === "popup:state") return getTab(msg.tabId);
    if (msg.type === "popup:recheck") {
      const st = await getTab(msg.tabId);
      if (st?.url) await handleNavigation(msg.tabId, st.url, st.documentId, { force: true });
      return getTab(msg.tabId);
    }
    if (msg.type === "popup:trust") {
      const st = await getTab(msg.tabId);
      const d = st?.url && normalizeDomain(new URL(st.url).hostname);
      if (d) {
        const s = await getSettings();
        await saveSettings({ allowlist: [...new Set([...s.allowlist, d])] });
        await handleNavigation(msg.tabId, st.url, st.documentId);
      }
      return getTab(msg.tabId);
    }
    if (msg.type === "popup:feedback") {
      const st = await getTab(msg.tabId);
      if (!st?.url || !["phishing", "legitimate"].includes(msg.label)) return { ok: false };
      const s = await getSettings();
      await callApi("/feedback", {
        url: redactUrl(st.url), label: msg.label, predicted_score: st.result?.risk_score ?? null,
      }, s);
      return { ok: true };
    }
    return { ok: false };
  })().then(sendResponse, (e) => sendResponse({ ok: false, error: String(e.message || e) }));
  return true;
});
