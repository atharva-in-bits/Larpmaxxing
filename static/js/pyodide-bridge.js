/* Static-hosting bridge (GitHub Pages).
 *
 * GitHub Pages can only serve files, so this script runs the project's unchanged
 * Python backend (Flask app, simulator, detection engine, SQLite) inside the
 * browser with Pyodide (CPython compiled to WebAssembly). Calls the dashboard
 * makes to /api/... are answered by the Flask app through its test client instead
 * of the network. Each visitor gets a private in-memory database that is rebuilt
 * (all 7 scenarios) on every page load.
 */
(() => {
  "use strict";
  const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v0.27.2/full/";
  const here = new URL(".", document.currentScript.src);          // .../static/js/
  const appScript = document.currentScript.dataset.app || "dashboard.js";   // the page's own script
  const siteRoot = new URL("../../", here);                        // site root

  // ---------------------------------------------------------------- loading UI
  const overlay = document.createElement("div");
  overlay.id = "pyLoading";
  overlay.setAttribute("role", "status");
  overlay.innerHTML = `<div class="card"><div class="spinner" aria-hidden="true"></div>
    <h2>Starting the simulator in your browser</h2>
    <p id="pyStep">Loading Python runtime&hellip;</p>
    <p class="hint">Runs entirely on your device with Pyodide (Python in WebAssembly). First visit downloads about 15&nbsp;MB; later visits use the browser cache.</p></div>`;
  const style = document.createElement("style");
  style.textContent = `
    #pyLoading{position:fixed;inset:0;z-index:1000;display:grid;place-items:center;padding:16px;
      background:color-mix(in srgb,var(--bg,#f5f6f8) 88%,transparent);backdrop-filter:blur(2px)}
    #pyLoading .card{max-width:440px;text-align:center}
    #pyLoading h2{margin:.6rem 0 .3rem;font-size:1.05rem}
    #pyLoading p{margin:.3rem 0}
    #pyLoading .spinner{width:34px;height:34px;margin:0 auto;border-radius:50%;
      border:3px solid var(--border,#ccd);border-top-color:var(--accent,#257de0);animation:pyspin 0.9s linear infinite}
    #pyLoading.error .spinner{display:none}
    @keyframes pyspin{to{transform:rotate(360deg)}}
    @media (prefers-reduced-motion:reduce){#pyLoading .spinner{animation:none}}`;
  document.head.appendChild(style);
  const showOverlay = () => document.body.appendChild(overlay);
  if (document.body) showOverlay(); else document.addEventListener("DOMContentLoaded", showOverlay);
  const step = (msg) => { const el = overlay.querySelector("#pyStep"); if (el) el.textContent = msg; };

  const loadScript = (src) => new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = src; s.onload = resolve; s.onerror = () => reject(new Error("could not load " + src));
    document.head.appendChild(s);
  });

  // ---------------------------------------------------------------- boot Python
  let handle = null;   // Python callable: (method, path, body) -> [status, content_type, text]

  async function boot() {
    await loadScript(PYODIDE + "pyodide.js");
    const py = await window.loadPyodide({ indexURL: PYODIDE });
    step("Loading SQLite and Flask…");
    await py.loadPackage(["sqlite3", "markupsafe", "micropip"]);
    const manifest = await (await fetch(new URL("pyapp/manifest.json", siteRoot))).json();
    const micropip = py.pyimport("micropip");
    await micropip.install(manifest.wheels.map((w) => new URL("pyapp/" + w, siteRoot).href), { deps: false });

    step("Loading the detection system…");
    const zip = await (await fetch(new URL("pyapp/" + manifest.app, siteRoot))).arrayBuffer();
    py.unpackArchive(zip, "zip", { extractDir: "/home/pyodide/rbs" });

    step("Running the 7 test scenarios…");
    await new Promise((r) => setTimeout(r, 30));   // let the message paint before blocking
    handle = py.runPython(`
import os, sys
os.environ["RBS_DB_PATH"] = "/tmp/rbs_detection.db"
sys.path.insert(0, "/home/pyodide/rbs")
from app import create_app, seed_if_empty
_app = create_app()
seed_if_empty()
_client = _app.test_client()

def _handle(method, path, body):
    r = _client.open(path, method=method, data=body, content_type="application/json")
    return [r.status_code, r.headers.get("Content-Type", ""), r.get_data(as_text=True)]
_handle`);
  }

  function callApi(method, path, body) {
    const [status, type, text] = handle(method, path, body ?? null).toJs();
    return { status, type, text };
  }

  // ------------------------------------------------- route /api/* to Python
  const realFetch = window.fetch.bind(window);
  const apiPath = (url) => {
    const u = new URL(url, location.href);
    if (u.origin !== location.origin) return null;
    const i = u.pathname.indexOf("/api/");
    return i === -1 ? null : u.pathname.slice(i) + u.search;
  };

  window.fetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    const path = apiPath(url);
    if (!path) return realFetch(input, init);
    await ready;
    const method = (init.method || (typeof input === "string" ? "GET" : input.method) || "GET").toUpperCase();
    // yield once so the browser can repaint (e.g. a "running..." toast) before Python blocks
    await new Promise((r) => setTimeout(r, 0));
    const { status, type, text } = callApi(method, path, init.body);
    return new Response(text, { status, headers: { "Content-Type": type } });
  };

  // links to /api/... (CSV export) cannot be served by Pages: download from Python
  document.addEventListener("click", async (ev) => {
    const a = ev.target.closest && ev.target.closest("a[href]");
    if (!a) return;
    const path = apiPath(a.href);
    if (!path) return;
    ev.preventDefault();
    await ready;
    const { status, type, text } = callApi("GET", path);
    if (status !== 200) return;
    const blobUrl = URL.createObjectURL(new Blob([text], { type }));
    const tmp = Object.assign(document.createElement("a"), { href: blobUrl, download: path.split("?")[0].split("/").slice(-2).join("_") });
    document.body.appendChild(tmp); tmp.click(); tmp.remove();
    setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  }, true);

  const ready = boot();
  ready
    .then(() => loadScript(new URL(appScript, here).href))
    .then(() => overlay.remove())
    .catch((e) => {
      overlay.classList.add("error");
      step("Could not start the simulator: " + e.message + ". Try reloading the page, or use a current Chrome, Edge, Firefox or Safari.");
      console.error(e);
    });
})();
