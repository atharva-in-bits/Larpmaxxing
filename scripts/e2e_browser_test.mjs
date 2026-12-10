// End-to-end browser test of the running dashboard via the Chrome DevTools Protocol.
// Drives a real (headless) Microsoft Edge / Chromium: clicks buttons, edits config,
// opens the drawer, and fails on any uncaught JS error.
//
// Usage (app must be running on :5000):
//   node --experimental-websocket scripts/e2e_browser_test.mjs     (Node 20)
//   node scripts/e2e_browser_test.mjs                              (Node >= 22)
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const BASE = process.env.RBS_URL || "http://127.0.0.1:5000";
const PORT = 9333;
const OUT = "docs/screenshots";
const candidates = [
  process.env.BROWSER,
  "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  "/usr/bin/chromium", "/usr/bin/google-chrome",
].filter(Boolean);
const browserPath = candidates.find((p) => existsSync(p));
if (!browserPath) { console.error("No Chromium-based browser found"); process.exit(2); }

const profile = mkdtempSync(join(tmpdir(), "rbs-cdp-"));
const browser = spawn(browserPath, ["--headless=new", "--disable-gpu", `--remote-debugging-port=${PORT}`,
  `--user-data-dir=${profile}`, "--no-first-run", "about:blank"], { stdio: "ignore" });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ws, seq = 0;
const pending = new Map();
const jsErrors = [];
const results = [];

function send(method, params = {}) {
  const id = ++seq;
  ws.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
}
async function evaluate(expr) {
  const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result.value;
}
async function waitFor(expr, timeout = 15000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeout) {
    try { if (await evaluate(expr)) return true; } catch (_) { /* not ready */ }
    await sleep(150);
  }
  throw new Error("timeout waiting for: " + expr);
}
async function check(name, fn) {
  try { const detail = await fn(); results.push({ name, ok: true, detail }); console.log(`PASS  ${name}${detail ? "  — " + detail : ""}`); }
  catch (e) { results.push({ name, ok: false, detail: e.message }); console.log(`FAIL  ${name}  — ${e.message}`); }
}
async function screenshot(file) {
  const r = await send("Page.captureScreenshot", { format: "png" });
  mkdirSync(OUT, { recursive: true });
  writeFileSync(join(OUT, file), Buffer.from(r.data, "base64"));
}
const click = (sel) => evaluate(`(() => { const el = document.querySelector(${JSON.stringify(sel)}); if (!el) throw new Error(${JSON.stringify("missing " + sel)}); el.click(); return true; })()`);
const text = (sel) => evaluate(`document.querySelector(${JSON.stringify(sel)})?.textContent.trim()`);

async function main() {
  let target;
  for (let i = 0; i < 50 && !target; i++) {
    try { target = (await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json()).find((t) => t.type === "page"); }
    catch (_) { await sleep(200); }
  }
  if (!target) throw new Error("browser did not expose a page target");
  ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => ws.addEventListener("open", r));
  ws.addEventListener("message", (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id).resolve(m.result || {}); pending.delete(m.id); }
    if (m.method === "Runtime.exceptionThrown") jsErrors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
    if (m.method === "Runtime.consoleAPICalled" && m.params.type === "error") jsErrors.push(m.params.args.map((a) => a.value ?? a.description).join(" "));
    if (m.method === "Log.entryAdded" && m.params.entry.level === "error") jsErrors.push(m.params.entry.text + " " + (m.params.entry.url || ""));
  });
  await send("Page.enable"); await send("Runtime.enable"); await send("Log.enable");
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
  // ---------------------------------------------------------- live simulation page
  await send("Page.navigate", { url: BASE + "/?theme=light" });

  await check("welcome screen opens on the first visit and closes", async () => {
    await waitFor("document.querySelector('#intro') && document.querySelector('#intro').open", 120000);
    await sleep(400);
    await screenshot("00c_welcome.png");
    await click("#introStart");
    await waitFor("!document.querySelector('#intro').open");
    // the dialog's close event (which stores the flag) fires just after it closes
    await waitFor("localStorage.getItem('rbs-intro-seen') === '1'", 3000);
    return "shown once, remembered";
  });

  await check("live simulation starts and phones connect to real cells", async () => {
    await waitFor("document.querySelectorAll('#map [data-phone]').length === 10", 120000);
    await waitFor("document.querySelectorAll('#map .link.legit').length >= 8", 20000);
    return `${await evaluate("document.querySelectorAll('#map .tower').length")} towers, 10 phones`;
  });

  await check("narrator explains the current situation", async () => {
    const now = await text("#narNow");
    if (!now.includes("real towers")) throw new Error("narrator says: " + now);
    return now;
  });

  await check("hovering a phone shows a tooltip", async () => {
    await evaluate(`(() => { const el = document.querySelector('#map [data-phone] rect.body'); const r = el.getBoundingClientRect();
      el.dispatchEvent(new PointerEvent('pointermove', { bubbles: true, clientX: r.x + 4, clientY: r.y + 4 })); })()`);
    const tip = await evaluate("!document.querySelector('#mapTip').hidden && document.querySelector('#mapTip').textContent");
    if (!tip || !tip.startsWith("Phone")) throw new Error("tooltip: " + tip);
    return tip;
  });

  await check("fake base station lures phones and the detector flags it", async () => {
    await evaluate("document.querySelector('[data-speed=\"4\"]').click()");
    await click("#launchBtn");
    await waitFor("document.querySelector('#map .fake') && document.querySelectorAll('#map .link.attack').length + document.querySelector('#chain').textContent.includes('phone') > 0", 30000);
    await waitFor("/High Risk|Suspicious/.test(document.querySelector('#verdict').textContent)", 60000);
    await waitFor("document.querySelector('#narrator').classList.contains('safe')", 10000);
    const fooled = await evaluate("document.querySelector('#report .tile b').textContent");
    if (!(Number(fooled) > 0)) throw new Error("attack report shows " + fooled + " phones fooled");
    const verdict = await text("#verdict b");
    const ev = await evaluate("[...document.querySelectorAll('#evidence li')].map(l => l.firstChild.textContent).join('; ')");
    await evaluate("document.querySelector('#mapTip').hidden = true");
    await sleep(2500);
    await screenshot("00_live_simulation.png");
    return `${verdict} — ${ev} — report: ${fooled} phones fooled`;
  });

  await check("defences: SUCI concealment protects identities", async () => {
    const t = await evaluate("document.querySelector('#log').textContent");
    if (!/SUCI concealment kept Phone \d+'s identity hidden/.test(t)) throw new Error("no SUCI protection event in log");
    return "log shows identity protected";
  });

  await check("glossary term and attack step explanations open", async () => {
    await click('#defSuciLabel .term, .defs-list [data-term="suci"]');
    await waitFor("!document.querySelector('#termPop').hidden && document.querySelector('#termPop').textContent.includes('scrambled')");
    const stillOn = await evaluate("document.querySelector('#defSuci').checked");
    if (!stillOn) throw new Error("clicking the term toggled the defence");
    await click('#chain [data-step="3"]');
    await waitFor("document.querySelector('#chain li.open .more') && document.querySelector('#chain li.open .more').textContent.includes('What stops it')");
    await click('#chain [data-step="3"]');
    return "SUCI definition shown, step 4 explained";
  });

  await check("switching detection off and removing the fake", async () => {
    await evaluate("document.querySelector('#defDetect').click()");
    await waitFor("document.querySelector('#verdict').textContent.includes('Detection is off')");
    await evaluate("document.querySelector('#defDetect').click()");
    await click("#launchBtn");
    await waitFor("!document.querySelector('#map .fake')");
    return "detection toggle and fake removal work";
  });

  await check("experiment 'What does SUCI protect?' ends with stolen IDs", async () => {
    await click('[data-exp="suci"]');
    await waitFor("document.querySelector('#map .fake') && !document.querySelector('#defSuci').checked", 15000);
    await waitFor("[...document.querySelectorAll('#report .tile')].some(t => t.textContent.includes('IDs stolen') && Number(t.querySelector('b').textContent) > 0)", 60000);
    const stolen = await evaluate("[...document.querySelectorAll('#report .tile')].find(t => t.textContent.includes('IDs stolen')).querySelector('b').textContent");
    await evaluate("document.querySelector('#defSuci').click()");
    await click("#launchBtn");
    return `${stolen} IDs stolen with SUCI off`;
  });

  await check("live page at phone width (390px) has no horizontal scroll", async () => {
    await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await sleep(600);
    const sw = await evaluate("document.documentElement.scrollWidth");
    await screenshot("00b_live_mobile.png");
    await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
    if (sw > 390) throw new Error("scrollWidth " + sw);
    return `scrollWidth ${sw}px`;
  });

  // ------------------------------------------------------------- analysis dashboard
  await send("Page.navigate", { url: BASE + "/analysis.html?theme=light" });

  await check("dashboard loads, Chart.js present, KPIs rendered", async () => {
    // generous timeout: the GitHub Pages build first downloads and starts Pyodide
    await waitFor("window.Chart && document.querySelectorAll('#kpis .kpi').length === 6", 120000);
    return `${await evaluate("Object.keys(Chart.instances).length")} charts instantiated`;
  });

  await check("run scenario 'Unknown cell identity' from the UI", async () => {
    const before = await evaluate("document.querySelectorAll('#runSel option').length");
    await evaluate("document.querySelector('#scenarioSel').value='unknown_cell'; document.querySelector('#scenarioSel').dispatchEvent(new Event('change'))");
    await click("#runBtn");
    await waitFor(`document.querySelectorAll('#runSel option').length === ${before + 1} && document.querySelector('#toast').textContent.includes('complete')`);
    const sel = await evaluate("document.querySelector('#runSel').selectedOptions[0].textContent");
    if (!sel.includes("Unknown cell")) throw new Error("run selector shows " + sel);
    const susp = await evaluate("document.querySelectorAll('#kpis .kpi .value')[2].textContent");
    if (susp !== "1") throw new Error("suspicious cells KPI = " + susp);
    return `${sel}; suspicious cells KPI = ${susp}`;
  });

  await check("alerts tab shows a Suspicious alert and acknowledge toggles", async () => {
    await click('.tab[data-tab="alerts"]');
    await waitFor("document.querySelector('#tab-alerts').classList.contains('active')");
    const sev = await text("#alertsTable tbody tr td .badge");
    if (!sev.includes("Suspicious")) throw new Error("severity " + sev);
    await click("#alertsTable [data-ack]");
    await waitFor("document.querySelector('#alertsTable [data-ack]').textContent === 'Acknowledged'");
    return sev;
  });

  await check("observation filter + detail drawer", async () => {
    await click('.tab[data-tab="observations"]');
    await evaluate("document.querySelector('#obsFilter').value='Suspicious'; document.querySelector('#obsFilter').dispatchEvent(new Event('change'))");
    await waitFor("[...document.querySelectorAll('#obsTable tbody tr')].length > 0 && [...document.querySelectorAll('#obsTable tbody tr td:nth-child(14)')].every(td => td.textContent.includes('Suspicious'))");
    const n = await evaluate("document.querySelectorAll('#obsTable tbody tr').length");
    await click("#obsTable tbody tr.clickable");
    await waitFor("!document.querySelector('#drawer').hidden && document.querySelector('#drawerBody').textContent.includes('cell_unknown')");
    await screenshot("09_observation_drawer.png");
    await click("#drawerClose");
    await waitFor("document.querySelector('#drawer').hidden");
    return `${n} Suspicious rows, drawer lists cell_unknown`;
  });

  await check("CSV export link serves labelled dataset", async () => {
    const href = await evaluate("document.querySelector('#csvLink').href");
    // fetch from inside the page so the static (Pyodide) build can answer it too
    const body = await evaluate(`fetch(${JSON.stringify(href)}).then((r) => r.text())`);
    if (!body.startsWith("# SIMULATED DATA")) throw new Error("unexpected CSV");
    return `${body.split("\n").length - 3} data rows`;
  });

  await check("config change re-evaluates (suspicious threshold 40 -> no alert)", async () => {
    await click('.tab[data-tab="config"]');
    await evaluate("document.querySelector('input[name=\"thresholds.suspicious\"]').value = 40");
    await evaluate("document.querySelector('#cfgForm').requestSubmit()");
    await waitFor("document.querySelector('#cfgMsg').textContent.startsWith('Saved')");
    await waitFor("document.querySelectorAll('#kpis .kpi .value')[2].textContent === '0'");
    const msg = await text("#cfgMsg");
    await click("#cfgReset");
    await waitFor("document.querySelector('#cfgMsg').textContent.startsWith('Defaults restored')");
    await waitFor("document.querySelectorAll('#kpis .kpi .value')[2].textContent === '1'");
    return msg + " → restored defaults, KPI back to 1";
  });

  await check("invalid config is rejected with a message", async () => {
    await evaluate("document.querySelector('input[name=\"thresholds.suspicious\"]').value = 90");
    await evaluate("document.querySelector('#cfgForm').requestSubmit()");
    await waitFor("document.querySelector('#cfgMsg').textContent.startsWith('Error')");
    const m = await text("#cfgMsg");
    await evaluate("document.querySelector('input[name=\"thresholds.suspicious\"]').value = 25");
    // the 400 response is the expected outcome of this check, not a page error
    for (let i = jsErrors.length - 1; i >= 0; i--) if (/400 \(BAD REQUEST\).*\/api\/config/.test(jsErrors[i])) jsErrors.splice(i, 1);
    return m;
  });

  await check("history row click switches the viewed run", async () => {
    await click('.tab[data-tab="history"]');
    const rows = await evaluate("document.querySelectorAll('#historyTable tbody tr').length");
    await click("#historyTable tbody tr:last-child");
    await waitFor("document.querySelector('#tab-overview').classList.contains('active') && document.querySelector('#runSel').selectedOptions[0].textContent.startsWith('#1 ')");
    return `${rows} runs listed, switched to run #1`;
  });

  await check("theme toggle switches light/dark and re-renders charts", async () => {
    const a = await evaluate("document.documentElement.dataset.theme");
    await click("#themeBtn");
    const b = await evaluate("document.documentElement.dataset.theme");
    await click("#themeBtn");
    if (a === b) throw new Error("theme unchanged");
    return `${a} → ${b} → ${await evaluate("document.documentElement.dataset.theme")}`;
  });

  await check("clear history and run all scenarios", async () => {
    await evaluate("window.confirm = () => true");   // avoid a blocking modal in automation
    await click("#resetBtn");
    await waitFor("document.querySelector('#runSel').textContent.includes('No runs yet')");
    await click("#runAllBtn");
    await waitFor("document.querySelectorAll('#runSel option').length === 7", 30000);
    await click('.tab[data-tab="evaluation"]');
    await waitFor("document.querySelectorAll('#evalTable tbody tr').length === 8");
    return "7 runs created, evaluation table has 7 scenarios + pooled row";
  });

  await check("phone width (390px) has no horizontal page scroll", async () => {
    await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await click('.tab[data-tab="overview"]');
    await sleep(600);
    const sw = await evaluate("document.documentElement.scrollWidth");
    await screenshot("10_mobile_overview.png");
    if (sw > 390) throw new Error("scrollWidth " + sw);
    return `scrollWidth ${sw}px`;
  });

  await check("no uncaught JavaScript errors", async () => {
    if (jsErrors.length) throw new Error(jsErrors.join(" | "));
    return "0 errors";
  });
}

main().catch((e) => { console.error("FATAL", e); results.push({ ok: false }); })
  .finally(() => {
    try { ws && ws.close(); } catch (_) { /* ignore */ }
    browser.kill();
    setTimeout(() => { try { rmSync(profile, { recursive: true, force: true }); } catch (_) { /* ignore */ } }, 500);
    const failed = results.filter((r) => !r.ok).length;
    console.log(`\n${results.length - failed}/${results.length} browser checks passed`);
    process.exitCode = failed ? 1 : 0;
  });
