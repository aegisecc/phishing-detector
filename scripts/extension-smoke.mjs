// End-to-end smoke test: real extension in Edge/Chromium against a running API.
//
//   API_URL=http://127.0.0.1:5000 API_KEY=pd_... node scripts/extension-smoke.mjs
//
// Pages are served by Playwright request interception, so no real phishing site
// is visited; the API still analyses the (fake) hostnames for real.
import { chromium } from "playwright-core";
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const extDir = path.join(root, "extension");
const outDir = path.join(root, "scripts", "out");
mkdirSync(outDir, { recursive: true });
const { API_URL = "http://127.0.0.1:5000", API_KEY } = process.env;
if (!API_KEY) throw new Error("set API_KEY");
const browserPath = process.env.BROWSER ||
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe";

const PHISH = "http://paypal-account-verify-secure7.xyz/webscr/login/verify.php?cmd=_login&session=8812731";
const LEGIT = "https://www.wikipedia.org/wiki/Special:Random";

const ctx = await chromium.launchPersistentContext(mkdtempSync(path.join(tmpdir(), "pg-")), {
  executablePath: browserPath,
  headless: false,
  args: [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
});
let failures = 0;
const check = (ok, msg) => { console.log(`${ok ? "PASS" : "FAIL"} ${msg}`); if (!ok) failures++; };

try {
  let [sw] = ctx.serviceWorkers();
  sw ||= await ctx.waitForEvent("serviceworker", { timeout: 15000 });
  await sw.evaluate(([apiUrl, apiKey]) => chrome.storage.local.set({ settings: { apiUrl, apiKey } }),
    [API_URL, API_KEY]);

  const page = await ctx.newPage();
  // Serve fake pages for the two test hosts; everything else (the API) goes out.
  await ctx.route(/paypal-account-verify-secure7\.xyz|wikipedia\.org/, (route) => route.fulfill({
    contentType: "text/html",
    body: `<!doctype html><title>Test page</title><h1>${new URL(route.request().url()).hostname}</h1>
      <form><input type=password></form>
      <script>setInterval(() => document.querySelector('phish-guard-warning')?.remove(), 200)</script>`,
  }));

  const tabState = async () => sw.evaluate(async () => {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return (await chrome.storage.session.get(`tab:${tab.id}`))[`tab:${tab.id}`];
  });
  // Wait for the state of *this* page: after a navigation the previous page's
  // finished state is still stored until the new analysis writes over it.
  const waitDone = async (url) => {
    for (let i = 0; i < 60; i++) {
      const st = await tabState();
      if (st && st.url === url && ["done", "error"].includes(st.status) &&
          (st.status !== "done" || st.level !== "high" || st.warned)) return st;
      await page.waitForTimeout(250);
    }
    return tabState();
  };

  // 1) high-risk page -> red, modal shown, survives the page trying to remove it
  await page.goto(PHISH);
  let st = await waitDone(PHISH);
  check(st?.status === "done", `phish analysed (status=${st?.status} ${st?.error || ""})`);
  check(st?.level === "high", `phish scored high (${st?.result?.risk_score})`);
  check(st?.result && !JSON.stringify(st.result).includes("8812731"), "query secret not stored");
  await page.waitForTimeout(800); // hostile page script removes the host every 200 ms
  check(await page.locator("phish-guard-warning").count() === 1, "warning modal present (re-attached after removal)");
  const shadowOpen = await page.evaluate(() => document.querySelector("phish-guard-warning")?.shadowRoot);
  check(shadowOpen === null, "modal shadow root is closed to the page");
  await page.screenshot({ path: path.join(outDir, "phish-warning.png") });

  // Escape must not dismiss
  await page.keyboard.press("Escape");
  await page.waitForTimeout(300);
  check(await page.locator("phish-guard-warning").count() === 1, "Escape does not dismiss");

  // Synthetic click from the page must not dismiss (it cannot even reach the button)
  // 2) Proceed anyway
  // A page-dispatched click can't even reach the button (closed shadow root);
  // use a real mouse click on "Proceed anyway" (bottom-right button of the centred dialog, 1280x720 viewport).
  await page.mouse.click(760, 618);
  await page.waitForTimeout(500);
  check(await page.locator("phish-guard-warning").count() === 0 && page.url() === PHISH,
    "Proceed anyway dismisses and stays on the page");
  let log = {};
  for (let i = 0; i < 20 && !log.warnLog?.length; i++) {
    await page.waitForTimeout(200);
    log = await sw.evaluate(() => chrome.storage.local.get("warnLog"));
  }
  check(log.warnLog?.[0]?.action === "proceeded", `proceed logged (${JSON.stringify(log.warnLog?.[0] || null)})`);

  // 3) legit page -> green, no modal
  await page.goto(LEGIT);
  st = await waitDone(LEGIT);
  check(st?.level === "low", `legit scored low (${st?.result?.risk_score}, ${st?.error || ""})`);
  check(await page.locator("phish-guard-warning").count() === 0, "no modal on legit page");

  // 4) popup renders state
  const extId = new URL(sw.url()).host;
  const popup = await ctx.newPage();
  await popup.goto(`chrome-extension://${extId}/options.html`);
  await popup.click("#test");
  await popup.waitForFunction(() => document.querySelector("#msg").textContent.length > 0, null, { timeout: 8000 });
  const msg = await popup.textContent("#msg");
  check(msg.startsWith("Connected"), `options test connection: ${msg}`);
  await popup.screenshot({ path: path.join(outDir, "options.png"), fullPage: true });
} finally {
  await ctx.close();
}
console.log(failures ? `${failures} check(s) failed` : "all checks passed");
process.exit(failures ? 1 : 0);
