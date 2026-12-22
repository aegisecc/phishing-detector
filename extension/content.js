// Injected on demand (chrome.scripting) only into pages scored high-risk.
// Runs in the extension's isolated world: page scripts cannot call into it.
(() => {
  if (globalThis.__phishGuardLoaded) return;
  globalThis.__phishGuardLoaded = true;

  let host = null;
  let dialog = null;
  let observer = null;

  const STYLE = `
    /* Important declarations from inside the shadow root beat the page's own
       !important rules, so a hostile stylesheet cannot hide or shrink the overlay. */
    :host { all: initial !important; display: block !important; position: fixed !important;
      inset: 0 !important; z-index: 2147483647 !important; background: rgba(80, 0, 0, .72) !important;
      visibility: visible !important; opacity: 1 !important; }
    dialog { all: revert; position: fixed; inset: 0; margin: auto; height: fit-content; box-sizing: border-box; width: min(520px, calc(100vw - 32px));
      max-height: calc(100vh - 32px); overflow: auto; padding: 0; border: 0; border-radius: 14px;
      background: #fff; color: #1b1b1f; font: 15px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif;
      box-shadow: 0 24px 64px rgba(0,0,0,.45); }
    dialog::backdrop { background: rgba(80, 0, 0, .72); backdrop-filter: blur(3px); }
    .head { background: #b71c1c; color: #fff; padding: 20px 24px; }
    .head h1 { margin: 0 0 4px; font-size: 22px; font-weight: 700; }
    .head p { margin: 0; opacity: .92; word-break: break-all; }
    .score { font-size: 34px; font-weight: 800; letter-spacing: -.5px; }
    .body { padding: 18px 24px 8px; }
    h2 { font-size: 13px; text-transform: uppercase; letter-spacing: .06em; color: #6b6b75; margin: 14px 0 6px; }
    ul { margin: 0; padding-left: 20px; }
    li { margin: 2px 0; }
    dl { display: grid; grid-template-columns: auto 1fr; gap: 2px 14px; margin: 0; }
    dt { color: #6b6b75; } dd { margin: 0; }
    .actions { display: flex; gap: 10px; padding: 18px 24px 22px; flex-wrap: wrap; }
    button { all: revert; flex: 1 1 180px; font: 600 15px system-ui, sans-serif; padding: 12px 16px;
      border-radius: 9px; cursor: pointer; border: 1px solid transparent; }
    .leave { background: #b71c1c; color: #fff; }
    .leave:focus-visible, .proceed:focus-visible { outline: 3px solid #1565c0; outline-offset: 2px; }
    .proceed { background: transparent; color: #6b6b75; border-color: #c9c9d1; }
  `;

  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    for (const c of children) node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    return node;
  }

  const fmt = (v, suffix = "") => (v === null || v === undefined ? "unknown" : `${v}${suffix}`);
  const yesNo = (v) => (v === 1 ? "yes" : v === 0 ? "no" : "unknown");

  function build(result) {
    const pct = Math.round(result.risk_score * 100);
    const factors = result.risk_factors.length ? result.risk_factors : ["Model score above threshold"];
    const leave = el("button", { class: "leave", type: "button" }, "Leave this page");
    const proceed = el("button", { class: "proceed", type: "button" }, "Proceed anyway");
    dialog = el("dialog", { role: "alertdialog", "aria-labelledby": "pg-title" },
      el("div", { class: "head" },
        el("h1", { id: "pg-title" }, "Warning: likely phishing site"),
        el("div", { class: "score" }, `${pct}% phishing risk`),
        el("p", {}, result.hostname || location.hostname)),
      el("div", { class: "body" },
        el("h2", {}, "Why"),
        el("ul", {}, ...factors.map((f) => el("li", {}, f))),
        el("h2", {}, "SSL certificate"),
        el("dl", {},
          el("dt", {}, "Issuer"), el("dd", {}, fmt(result.ssl.issuer)),
          el("dt", {}, "Expires"), el("dd", {}, fmt(result.ssl.expires)),
          el("dt", {}, "Valid"), el("dd", {}, yesNo(result.ssl.valid))),
        el("h2", {}, "Domain / DNS"),
        el("dl", {},
          el("dt", {}, "Domain age"), el("dd", {}, fmt(result.dns.domain_age_days, " days")),
          el("dt", {}, "Resolves"), el("dd", {}, yesNo(result.dns.record_exists)),
          el("dt", {}, "Mail (MX)"), el("dd", {}, yesNo(result.dns.has_mx)),
          el("dt", {}, "Name servers"), el("dd", {}, fmt(result.dns.ns_count)))),
      el("div", { class: "actions" }, leave, proceed));

    // Not dismissible by Escape or by clicking outside: only the two buttons close it.
    dialog.addEventListener("cancel", (e) => e.preventDefault());
    leave.addEventListener("click", (e) => {
      if (!e.isTrusted) return; // ignore synthetic clicks
      chrome.runtime.sendMessage({ type: "phishguard:leave" });
    });
    proceed.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      teardown();
      chrome.runtime.sendMessage({ type: "phishguard:proceed" });
    });
    return leave;
  }

  function mount() {
    if (!host.isConnected) (document.documentElement || document).append(host);
    if (!dialog.open) dialog.showModal(); // top layer: page z-index cannot cover it
  }

  function teardown() {
    observer?.disconnect();
    observer = null;
    dialog?.close();
    host?.remove();
    host = dialog = null;
  }

  function show(result) {
    if (host) return;
    host = document.createElement("phish-guard-warning");
    const root = host.attachShadow({ mode: "closed" });
    root.append(el("style", {}, STYLE));
    const focusTarget = build(result);
    root.append(dialog);
    mount();
    focusTarget.focus();
    // A hostile page may try to remove or close the warning: put it back.
    observer = new MutationObserver(() => { if (host) mount(); });
    observer.observe(document.documentElement, { childList: true, subtree: false, attributes: true });
    dialog.addEventListener("close", () => { if (host) queueMicrotask(mount); });
  }

  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id !== chrome.runtime.id) return;
    if (msg?.type === "phishguard:show" && msg.result) show(msg.result);
  });
})();
