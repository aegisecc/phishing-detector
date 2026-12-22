const $ = (id) => document.getElementById(id);

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
const tabId = tab?.id;

const send = (type, extra = {}) => chrome.runtime.sendMessage({ type, tabId, ...extra });

function render(st) {
  const dot = $("dot");
  $("error").hidden = true;
  $("details").hidden = true;
  $("score").textContent = "";
  dot.className = "dot grey";
  if (!st) {
    $("status").textContent = "Not checked (browser page or not loaded yet)";
    return;
  }
  try { $("host").textContent = new URL(st.url).hostname; } catch { $("host").textContent = "-"; }
  const labels = {
    skipped: "Not analyzed (internal or non-web page)",
    allowlisted: "Trusted by you (allowlist)",
    pending: "Analyzing...",
  };
  if (st.status === "allowlisted") dot.className = "dot green";
  if (labels[st.status]) { $("status").textContent = labels[st.status]; return; }
  if (st.status === "error") {
    $("status").textContent = "Could not analyze";
    $("error").textContent = st.error;
    $("error").hidden = false;
    return;
  }
  const r = st.result;
  const color = { low: "green", medium: "yellow", high: "red" }[st.level];
  dot.className = `dot ${color}`;
  $("score").textContent = `${Math.round(r.risk_score * 100)}%`;
  $("status").textContent = `${r.classification} - ${r.confidence} confidence`;
  $("recommendation").textContent = r.recommendation || "";
  const ul = $("factors");
  ul.replaceChildren(...(r.risk_factors.length ? r.risk_factors : ["None found"]).map((f) => {
    const li = document.createElement("li");
    li.textContent = f;
    return li;
  }));
  $("details").hidden = false;
}

async function refresh() { render(await send("popup:state")); }

function toast(text) {
  $("toast").textContent = text;
  setTimeout(() => { $("toast").textContent = ""; }, 3000);
}

$("recheck").addEventListener("click", async () => {
  $("status").textContent = "Analyzing...";
  render(await send("popup:recheck"));
});
$("trust").addEventListener("click", async () => render(await send("popup:trust")));
for (const [id, label] of [["report-phish", "phishing"], ["report-safe", "legitimate"]]) {
  $(id).addEventListener("click", async () => {
    const res = await send("popup:feedback", { label });
    toast(res?.ok ? "Thanks - queued for review" : `Failed: ${res?.error || "no result for this page"}`);
  });
}
$("options").addEventListener("click", (e) => { e.preventDefault(); chrome.runtime.openOptionsPage(); });

chrome.storage.session.onChanged.addListener((changes) => {
  if (changes[`tab:${tabId}`]) render(changes[`tab:${tabId}`].newValue);
});
refresh();
