// Helpers shared by the service worker, popup and options page.

export const DEFAULT_SETTINGS = Object.freeze({
  apiUrl: "http://127.0.0.1:5000",
  apiKey: "",
  thresholdHigh: 0.6,
  thresholdMedium: 0.3,
  allowlist: [],
  enabled: true,
});

export async function getSettings() {
  const stored = await chrome.storage.local.get("settings");
  return { ...DEFAULT_SETTINGS, ...(stored.settings || {}) };
}

export async function saveSettings(patch) {
  const next = { ...(await getSettings()), ...patch };
  await chrome.storage.local.set({ settings: next });
  return next;
}

// Shape-preserving redaction. MUST match ml/feature_extraction.py::redact_url:
// query + userinfo characters become a/0, the fragment is dropped. The server
// never sees query-string secrets (session tokens, reset codes, e-mails).
function shape(text) {
  let out = "";
  for (const ch of text) {
    if (/\p{L}/u.test(ch)) out += "a";
    else if (/\p{N}/u.test(ch)) out += "0";
    else out += ch;
  }
  return out;
}

export function redactUrl(href) {
  const u = new URL(href);
  let userinfo = "";
  if (u.username || u.password) {
    userinfo = shape(u.username) + (u.password ? ":" + shape(u.password) : "") + "@";
  }
  const query = u.search ? "?" + shape(u.search.slice(1)) : "";
  return `${u.protocol}//${userinfo}${u.host}${u.pathname}${query}`;
}

export async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function isPrivateIPv4(host) {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) || a >= 224;
}

// Hosts we never send to the API: intranet names would leak internal topology.
export function isAnalyzable(href) {
  let u;
  try { u = new URL(href); } catch { return false; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  const host = u.hostname.toLowerCase();
  if (!host.includes(".") || host.startsWith("[")) return false;
  if (/\.(local|internal|lan|localhost|home\.arpa)$/.test(host)) return false;
  return !isPrivateIPv4(host);
}

export function normalizeDomain(entry) {
  const d = String(entry).trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
  if (!/^[a-z0-9.-]+$/.test(d) || !d.includes(".") || d.length > 253) return null;
  return d;
}

export function isAllowlisted(hostname, allowlist) {
  const h = hostname.toLowerCase();
  return allowlist.some((d) => h === d || h.endsWith("." + d));
}

// API endpoint must be HTTPS unless it is on this machine; otherwise the API
// key and visited URLs would cross the network in clear text.
export function validateApiUrl(value) {
  let u;
  try { u = new URL(value); } catch { return "Not a valid URL"; }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) {
    return "Use https:// (plain http is only allowed for localhost)";
  }
  if (u.username || u.password || u.search || u.hash) return "No credentials, query or fragment";
  return null;
}

export function riskLevel(score, settings) {
  if (score >= settings.thresholdHigh) return "high";
  if (score >= settings.thresholdMedium) return "medium";
  return "low";
}
