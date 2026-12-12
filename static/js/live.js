/* Live simulation client: renders the 5G network state simulated on the Python
 * backend (/api/live/sim/*), including connected gNBs, 5G Core (AMF/AUSF/UDM/SMF/UPF),
 * UEs, rogue base station attacks, and NWDAF/rule-based detection.
 */
(() => {
  "use strict";

  const $ = (s) => document.querySelector(s);
  const setHTML = (el, html) => { if (el._html !== html) { el.innerHTML = html; el._html = html; } };
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const KM = 100;                       // SVG px per km
  const AREA = { w: 12, h: 9 };
  const CORE = { x: 1310, y: 450 };
  const WINDOW_S = 40;
  const TICK_MS = 180;

  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const clock = (t) => `${Math.floor(t / 60)}:${String(Math.floor(t % 60)).padStart(2, "0")}`;

  // what each detector rule means, in plain words
  const RULE_TEXT = {
    plmn_unauthorized: "Broadcasts a network ID that doesn't belong here",
    cell_unknown: "Its cell ID isn't in the operator's list of real cells",
    cell_plmn_mismatch: "Cell ID registered to a different network",
    cell_param_mismatch: "Cell settings don't match the operator's records",
    location_inconsistent: "Heard far away from where that cell really is",
    rsrp_excess: "Signal is much stronger than that cell could produce",
    auth_mac_failure: "Failed authentication: couldn't prove it knows the SIM key",
    auth_bypass: "Tried to skip authentication",
    auth_sync_failure: "Authentication sync error (weak sign)",
    null_integrity: "Switched off integrity protection",
    null_cipher: "Switched off encryption",
    identity_cleartext: "Asked phones for their permanent ID unencrypted",
    redirect_legacy: "Pushed phones down to 2G/3G",
    redirect_lte: "Redirected phones to 4G",
    reject_permanent: "Sent 'you're banned' rejects to lock phones out",
    reject_temporary: "Rejected phone registrations",
    reselection_priority: "Advertised an unusually high priority",
  };

  const simId = "sim-" + Math.random().toString(36).slice(2, 10);
  const S = {
    cells: [], cellsByKey: {}, phones: [], phonesById: {}, fake: null,
    t: 0, renderT: 0, speed: 1, playing: true,
    particles: [], selected: null, userPicked: false,
    verdict: null, detectorError: false, stats: null,
    logSeq: 0, stepping: false, lastTick: 0, dragging: false,
  };
  const defs = () => ({ suci: $("#defSuci").checked, block2g: $("#def2g").checked, detect: $("#defDetect").checked });
  const newStats = () => ({
    lured: new Set(), captured: new Set(), protectedId: new Set(), downgraded: new Set(),
    refused2g: new Set(), intercepted: new Set(), dos: new Set(), authRejects: new Set(), blocked: false,
  });

  async function api(path, body) {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sim_id: simId, since_log_seq: S.logSeq, ...body }),
    });
    if (!res.ok) throw new Error(res.statusText);
    return res.json();
  }

  function applySnapshot(snap) {
    S.t = snap.t;
    S.renderT = snap.t;
    const firstMap = S.cells.length === 0;
    S.cells = snap.cells;
    S.cellsByKey = Object.fromEntries(S.cells.map((c) => [c.key, c]));

    if (!S.dragging) {
      S.fake = snap.fake;
    } else if (S.fake && snap.fake) {
      S.fake.relay = snap.fake.relay;
      S.fake.boost = snap.fake.boost;
    }

    S.phones = snap.phones.map((ph) => ({
      ...ph,
      serving: ph.serving_fake ? S.fake : (ph.serving_key ? S.cellsByKey[ph.serving_key] || null : null),
    }));
    S.phonesById = Object.fromEntries(S.phones.map((p) => [p.id, p]));

    const st = snap.stats;
    S.stats = {
      lured: new Set(st.lured),
      captured: new Set(st.captured),
      protectedId: new Set(st.protectedId),
      downgraded: new Set(st.downgraded),
      refused2g: new Set(st.refused2g),
      intercepted: new Set(st.intercepted),
      dos: new Set(st.dos),
      authRejects: new Set(st.authRejects),
      blocked: !!st.blocked,
    };
    S.verdict = snap.verdict;
    S.particles = snap.particles || [];
    S.detectorError = false;

    const selId = S.selected ? S.selected.id : null;
    if (!S.userPicked && S.stats.lured.size > 0) {
      const firstLured = [...S.stats.lured][0];
      S.selected = S.phonesById[firstLured] || S.phones[0] || null;
    } else if (selId && S.phonesById[selId]) {
      S.selected = S.phonesById[selId];
    } else {
      S.selected = S.phones[0] || null;
    }

    if (snap.logs && snap.logs.length) {
      for (const entry of snap.logs) appendLog(entry);
      S.logSeq = snap.log_seq;
    }
    updateLaunchButton();
    if (firstMap) renderStaticMap();
  }

  // ------------------------------------------------------------------ setup
  async function init() {
    try { const t = localStorage.getItem("rbs-theme"); if (t) document.documentElement.dataset.theme = t; } catch (_) { /* no storage */ }
    const p = new URLSearchParams(location.search).get("theme");
    if (p === "light" || p === "dark") document.documentElement.dataset.theme = p;

    S.stats = newStats();
    bindUI();
    await restart();
    requestAnimationFrame(frame);
  }

  async function restart() {
    S.logSeq = 0;
    S.userPicked = false;
    S.selected = null;
    $("#log").innerHTML = "";
    const d = defs();
    const snap = await api("/api/live/sim/start", { suci: d.suci, block2g: d.block2g, detect: d.detect });
    applySnapshot(snap);
    renderStaticMap();
  }

  // ------------------------------------------------------------- the fake cell
  async function launchFake() {
    const snap = await api("/api/live/sim/fake", {
      action: "launch",
      attack: $("#attackSel").value,
      clone: $("#cloneChk").checked,
      boost: Number($("#powerRange").value),
    });
    applySnapshot(snap);
  }

  async function removeFake() {
    if (!S.fake) return;
    const snap = await api("/api/live/sim/fake", { action: "remove" });
    applySnapshot(snap);
  }

  const fakeBlocked = () => !!(S.fake && defs().detect && S.verdict && S.verdict.fakeFlagged);

  // ------------------------------------------------------------------- loop
  let last = performance.now(), lastUi = 0;
  function frame(now) {
    const dtReal = Math.min(0.1, (now - last) / 1000);
    last = now;
    if (S.playing) S.renderT += dtReal * S.speed;
    if (S.playing && !S.stepping && now - S.lastTick >= TICK_MS) {
      const dtSim = ((now - S.lastTick) / 1000) * S.speed;
      S.lastTick = now;
      stepBackend(Math.min(2.0, Math.max(0.05, dtSim)));
    }
    if (!defs().detect) S.verdict = null;
    renderDynamic();
    if (now - lastUi > 300) { lastUi = now; renderPanels(); }
    requestAnimationFrame(frame);
  }

  async function stepBackend(dt) {
    S.stepping = true;
    try {
      const snap = await api("/api/live/sim/step", { dt });
      applySnapshot(snap);
    } catch (_) {
      S.detectorError = true;
    }
    S.stepping = false;
  }

  // --------------------------------------------------------------- drawing
  const px = (v) => (v * KM).toFixed(1);
  const towerGlyph = (cls, x, y, label) => `
    <g class="${cls}" transform="translate(${px(x)},${px(y)})">
      <path d="M0 -24 L-10 8 M0 -24 L10 8 M-6 -6 L6 -6" stroke="currentColor" stroke-width="3.5" fill="none" stroke-linecap="round"/>
      <circle cy="-26" r="4.5" fill="currentColor"/>
      <path d="M-11 -36 a15 15 0 0 1 22 0 M-17 -43 a23 23 0 0 1 34 0" stroke="currentColor" stroke-width="2.5" fill="none" stroke-linecap="round"/>
      <text y="32" text-anchor="middle">${esc(label)}</text>
    </g>`;

  function renderStaticMap() {
    let g = `<rect x="0" y="0" width="${AREA.w * KM}" height="${AREA.h * KM}" fill="var(--map-bg)"/>`;
    for (let i = 1; i < AREA.w; i++) g += `<line x1="${i * KM}" y1="0" x2="${i * KM}" y2="${AREA.h * KM}" stroke="var(--map-grid)" stroke-width="1.5"/>`;
    for (let i = 1; i < AREA.h; i++) g += `<line x1="0" y1="${i * KM}" x2="${AREA.w * KM}" y2="${i * KM}" stroke="var(--map-grid)" stroke-width="1.5"/>`;
    g += `<line x1="${AREA.w * KM}" y1="0" x2="${AREA.w * KM}" y2="${AREA.h * KM}" stroke="var(--border)" stroke-width="2"/>`;
    for (const c of S.cells) g += `<line class="backhaul" x1="${px(c.x)}" y1="${px(c.y)}" x2="${CORE.x - 70}" y2="${CORE.y}"/>`;
    g += `<rect class="core-box" x="${CORE.x - 70}" y="${CORE.y - 45}" width="140" height="90" rx="12"/>
          <text class="core-text" x="${CORE.x}" y="${CORE.y - 4}" text-anchor="middle">5G core</text>
          <text x="${CORE.x}" y="${CORE.y + 22}" text-anchor="middle">operator</text>`;
    for (const c of S.cells) g += towerGlyph(c.partner ? "tower partner" : "tower", c.x, c.y, c.short);
    $("#map").innerHTML = `<g id="static">${g}</g><g id="dyn"></g>`;
  }

  const phoneColor = (ph) => ({ normal: "var(--ph-normal)", fake: "var(--ph-fake)", mitm: "var(--ph-fake)", down: "var(--ph-down)", off: "var(--ph-off)" }[ph.state]);

  function renderDynamic() {
    const dyn = $("#dyn");
    if (!dyn) return;
    let g = "";
    const f = S.fake;
    if (f && f.relay) g += `<path class="relay" d="M${px(f.x)} ${px(f.y)} Q ${CORE.x - 160} ${px(f.y)} ${CORE.x - 70} ${CORE.y + 20}"/>`;
    for (const ph of S.phones) {
      if (!ph.serving) continue;
      const cls = ph.serving.fake ? "attack" : "legit";
      g += `<line class="link ${cls}" x1="${px(ph.x)}" y1="${px(ph.y)}" x2="${px(ph.serving.x)}" y2="${px(ph.serving.y) - 26}"/>`;
    }
    const flowT = S.renderT * 0.6;
    for (const ph of S.phones) {
      const st = ph.serving;
      if (!st || ph.busy) continue;
      const k = (flowT + ph.n * 0.13) % 1;
      const col = st.fake ? "var(--link-attack)" : "var(--link-legit)";
      const tx = st.x, ty = st.y - 0.26;
      g += `<circle cx="${px(ph.x + (tx - ph.x) * k)}" cy="${px(ph.y + (ty - ph.y) * k)}" r="4.5" fill="${col}" opacity=".8"/>`;
      if (!st.fake || (f && f.relay)) {
        const coreX = (CORE.x - 70) / KM, coreY = CORE.y / KM;
        g += `<circle cx="${px(st.x + (coreX - st.x) * k)}" cy="${px(st.y + (coreY - st.y) * k)}" r="4" fill="${col}" opacity=".55"/>`;
      }
    }
    for (const p of S.particles) {
      const ph = S.phonesById[p.ph_id];
      if (!ph) continue;
      const k = Math.max(0, Math.min(1, (S.renderT - p.t0) / p.dur));
      const x = ph.x + (p.st_x - ph.x) * k, y = ph.y + (p.st_y - 0.26 - ph.y) * k;
      const col = p.kind === "attack" ? "var(--link-attack)" : p.kind === "defense" ? "var(--link-defense)" : "var(--link-legit)";
      g += `<circle cx="${px(x)}" cy="${px(y)}" r="6" fill="${col}"/>`;
    }
    if (f) {
      const flagged = fakeBlocked();
      const still = reduceMotion.matches;
      for (let i = 0; i < 3; i++) {
        const r = 30 + (((still ? 0 : S.renderT * 45) + i * 40) % 120) * (0.6 + f.boost / 35);
        const o = Math.max(0, 0.55 - r / 260);
        g += `<circle class="ring" cx="${px(f.x)}" cy="${px(f.y) - 26}" r="${r.toFixed(1)}" opacity="${o.toFixed(2)}"/>`;
      }
      g += `<g data-fake="1">${towerGlyph("fake", f.x, f.y, f.clone ? `Fake (${f.clone.short})` : "Fake cell")}
            <circle cx="${px(f.x)}" cy="${px(f.y) - 8}" r="42" fill="transparent"/></g>`;
      if (flagged) g += `<g transform="translate(${px(f.x) + 26},${px(f.y) - 58})"><path class="shield" d="M0 -14 -12 -9v7c0 7 5 12 12 13 7-1 12-6 12-13v-7Z"/><path d="M-5 -2 -1 2 6 -6" stroke="#fff" stroke-width="2.5" fill="none"/></g>`;
    }
    for (const ph of S.phones) {
      const sel = S.selected === ph ? " selected" : "";
      g += `<g class="phone${sel}" data-phone="${ph.id}" transform="translate(${px(ph.x)},${px(ph.y)})">
        <rect class="halo" x="-14" y="-19" width="28" height="38" rx="7"/>
        <rect class="body" x="-9" y="-14" width="18" height="28" rx="4" fill="${phoneColor(ph)}"/>
        <rect x="-4" y="9" width="8" height="2" rx="1" fill="#fff" opacity=".8"/>
        <text y="-22" text-anchor="middle">${ph.id}</text>
        <rect x="-22" y="-26" width="44" height="52" fill="transparent"/>
      </g>`;
    }
    dyn.innerHTML = g;
  }

  // ----------------------------------------------------------------- panels
  const CHAIN = [
    { t: "Camped on real cell", d: "Phones are attached to real cells and authenticate normally." },
    { t: "Attacker raises power", d: "The fake cell broadcasts the same network ID, louder than the real cell." },
    { t: "Phones switch to the fake", d: "Phones pick the strongest cell, so they move to the fake one." },
    { t: "Capture & downgrade", d: "The fake asks for phone identities and pushes phones to 2G, or locks them out." },
    { t: "Man-in-the-middle", d: "The fake relays traffic between phone and real network and can read it." },
    { t: "Detected & blocked", d: "Phone reports reveal the fake; the network tells phones to avoid it." },
  ];

  function chainStates() {
    const f = S.fake, st = S.stats, d = defs();
    const s = CHAIN.map(() => ({ cls: "", tag: "" }));
    s[0] = { cls: f ? "done" : "active", tag: "" };
    if (!f) return s;
    s[1] = { cls: "attack", tag: powerWord(f.boost) };
    const n = (k) => st[k].size;
    const plural = (k, word) => `${n(k)} ${word}${n(k) > 1 ? "s" : ""}`;
    if (n("lured")) s[2] = { cls: "attack", tag: plural("lured", "phone") };
    const hits = n("captured") + n("downgraded") + n("dos");
    const saves = new Set([...st.protectedId, ...st.refused2g]).size;
    if (f.attack === "mitm") s[3] = { cls: "", tag: "not used here" };
    else if (hits) s[3] = { cls: "attack", tag: [n("captured") && `${n("captured")} IDs stolen`, n("downgraded") && `${n("downgraded")} on 2G`, n("dos") && `${n("dos")} locked out`, saves && `${saves} protected`].filter(Boolean).join(" · ") };
    else if (saves) s[3] = { cls: "blocked", tag: `${saves} protected` };
    if (f.attack !== "mitm") s[4] = { cls: "", tag: "not used here" };
    else if (n("intercepted")) s[4] = { cls: "attack", tag: `${n("intercepted")} intercepted` };
    if (!d.detect) s[5] = { cls: "", tag: "detection off" };
    else if (fakeBlocked()) s[5] = { cls: "blocked", tag: S.verdict.fakeCell.classification };
    const lastHit = s.map((x) => x.cls).lastIndexOf("attack");
    if (lastHit >= 0 && !fakeBlocked()) s[lastHit].cls += " active";
    return s;
  }

  function renderPanels() {
    $("#clock").textContent = clock(S.t);
    const cs = chainStates();
    setHTML($("#chain"), CHAIN.map((c, i) => `<li class="${cs[i].cls}"><span class="num">${cs[i].cls.includes("blocked") ? "✓" : i + 1}</span>
      <span><b>${esc(c.t)}${cs[i].tag ? `<span class="tag">· ${esc(cs[i].tag)}</span>` : ""}</b><small>${esc(c.d)}</small></span></li>`).join(""));
    renderDetector();
    renderPhones();
  }

  function renderDetector() {
    const d = defs(), v = S.verdict, box = $("#verdict"), fill = $("#meter .fill");
    let cls = "", icon = "✓", title = "", sub = "", score = 0, ev = [];
    if (!d.detect) {
      cls = "off"; icon = "–"; title = "Detection is off";
      sub = "The network isn't checking phone reports, so a fake cell goes unnoticed.";
    } else if (S.detectorError) {
      cls = "off"; icon = "?"; title = "Detector unavailable"; sub = "Couldn't reach the detection engine.";
    } else if (!v) {
      cls = "off"; icon = "…"; title = "Starting up…"; sub = "Collecting phone reports.";
    } else {
      const target = v.fakeCell && v.fakeCell.is_alert ? v.fakeCell : v.flagged[0];
      if (!target) {
        title = "All cells look normal";
        sub = `Checked ${v.reports} phone reports from the last ${WINDOW_S} seconds.`;
        if (v.fakeCell) { score = v.fakeCell.score; ev = v.fakeCell.indicators; }
      } else {
        const isFake = target === v.fakeCell;
        cls = target.classification === "High Risk" ? "high" : "suspicious";
        icon = cls === "high" ? "✕" : "!";
        const who = isFake ? (S.fake.clone ? `a copy of ${S.fake.clone.short}` : "an unknown cell") : `cell ${target.nci.toString(16)}`;
        title = `${target.classification}: ${isFake ? "fake base station found" : "unusual cell"}`;
        sub = `Signal claiming to be ${who}. Based on reports from ${target.ue_count} phones nearby.`;
        score = target.score; ev = target.indicators;
      }
    }
    box.className = `verdict ${cls}`;
    setHTML(box, `<span class="ic" aria-hidden="true">${icon}</span><span><b>${esc(title)}</b><small>${esc(sub)}</small></span>`);
    fill.style.width = `${Math.min(100, score)}%`;
    fill.style.background = score >= 60 ? "var(--critical)" : score >= 25 ? "var(--warning)" : "var(--good)";
    $("#detHint").textContent = d.detect ? "uses phone reports" : "";
    setHTML($("#evidence"), ev.length
      ? ev.slice(0, 6).map((i) => `<li>${esc(RULE_TEXT[i.rule] || i.detail)}<small>${i.count}×</small></li>`).join("")
      : `<li class="empty">${d.detect ? "No warning signs yet." : ""}</li>`);
  }

  const stateWord = (ph) => ({ normal: ph.serving ? ph.serving.short : "searching", fake: "Fake cell", mitm: "Intercepted", down: "2G", off: "No service" }[ph.state]);

  function renderPhones() {
    setHTML($("#phones"), S.phones.map((ph) => `<button data-pick="${ph.id}" class="${S.selected === ph ? "sel" : ""}">
      <i style="background:${phoneColor(ph)}"></i>${ph.id} · ${esc(stateWord(ph))}</button>`).join(""));
    const ph = S.selected;
    if (!ph) return;
    $("#flowTitle").textContent = `Phone ${ph.n}: messages`;
    $("#flowHint").textContent = S.userPicked ? "" : (S.stats.lured.size ? "following the first phone the fake caught" : "click another phone to follow it");
    const items = ph.flow.slice(-14);
    const list = $("#flow");
    const key = items.length ? items[items.length - 1].t + items.length : 0;
    if (list.dataset.key === `${ph.id}:${key}`) return;
    list.dataset.key = `${ph.id}:${key}`;
    list.innerHTML = items.length
      ? items.map((m) => `<li><i class="k-${m.kind}"></i><span><span class="dir">${clock(m.t)} · ${esc(m.dir)}</span>${esc(m.text)}</span></li>`).join("")
      : `<li class="empty">No messages yet.</li>`;
    list.scrollTop = list.scrollHeight;
  }

  function appendLog(entry) {
    const li = document.createElement("li");
    li.innerHTML = `<time>${clock(entry.t)}</time><i class="k-${entry.kind}"></i><span>${esc(entry.text)}</span>`;
    const ul = $("#log");
    ul.prepend(li);
    while (ul.children.length > 80) ul.lastChild.remove();
  }

  const powerWord = (b) => (b <= 5 ? "Normal" : b <= 15 ? "Strong" : b <= 25 ? "Very strong" : "Extreme");

  function updateLaunchButton() {
    const b = $("#launchBtn");
    b.textContent = S.fake ? "Remove fake base station" : "Launch fake base station";
    b.classList.toggle("on", !!S.fake);
    $("#attackSel").disabled = !!S.fake;
    $("#cloneChk").disabled = !!S.fake;
  }

  // -------------------------------------------------------------------- UI
  function bindUI() {
    $("#playBtn").addEventListener("click", () => {
      S.playing = !S.playing;
      S.lastTick = performance.now();
      $("#playBtn").textContent = S.playing ? "Pause" : "Play";
      $("#playBtn").setAttribute("aria-pressed", String(S.playing));
    });
    document.querySelectorAll(".seg [data-speed]").forEach((b) => b.addEventListener("click", () => {
      S.speed = Number(b.dataset.speed);
      document.querySelectorAll(".seg [data-speed]").forEach((x) => {
        x.classList.toggle("active", x === b);
        x.setAttribute("aria-pressed", String(x === b));
      });
    }));
    $("#resetBtn").addEventListener("click", () => restart());
    $("#launchBtn").addEventListener("click", () => (S.fake ? removeFake() : launchFake()));
    $("#powerRange").addEventListener("input", () => {
      const b = Number($("#powerRange").value);
      $("#powerLbl").textContent = powerWord(b);
      if (S.fake) {
        S.fake.boost = b;
        api("/api/live/sim/fake", { action: "update", boost: b }).then(applySnapshot).catch(() => {});
      }
    });
    for (const [id, key] of [["#defSuci", "suci"], ["#def2g", "block2g"], ["#defDetect", "detect"]]) {
      $(id).addEventListener("change", (e) => {
        api("/api/live/sim/config", { [key]: e.target.checked }).then(applySnapshot).catch(() => {});
      });
    }
    $("#themeBtn").addEventListener("click", () => {
      const root = document.documentElement;
      const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
      root.dataset.theme = dark ? "light" : "dark";
      try { localStorage.setItem("rbs-theme", root.dataset.theme); } catch (_) { /* ignore */ }
    });
    $("#phones").addEventListener("click", (e) => {
      const b = e.target.closest("[data-pick]");
      if (b) { S.selected = S.phones.find((p) => p.id === b.dataset.pick); S.userPicked = true; renderPhones(); }
    });

    // map: click a phone to follow it, drag the fake tower to move it
    const svg = $("#map");
    const toKm = (ev) => {
      const pt = svg.createSVGPoint(); pt.x = ev.clientX; pt.y = ev.clientY;
      const p = pt.matrixTransform(svg.getScreenCTM().inverse());
      return { x: Math.max(0.2, Math.min(AREA.w - 0.2, p.x / KM)), y: Math.max(0.5, Math.min(AREA.h - 0.2, p.y / KM)) };
    };
    let lastMoveSent = 0;
    svg.addEventListener("pointerdown", (ev) => {
      const phoneEl = ev.target.closest("[data-phone]");
      if (phoneEl) { S.selected = S.phones.find((p) => p.id === phoneEl.dataset.phone); S.userPicked = true; renderPhones(); return; }
      if (S.fake && ev.target.closest("[data-fake]")) { S.dragging = true; svg.setPointerCapture(ev.pointerId); ev.preventDefault(); }
    });
    svg.addEventListener("pointermove", (ev) => {
      if (S.dragging && S.fake) {
        const pos = toKm(ev);
        Object.assign(S.fake, pos);
        const now = performance.now();
        if (now - lastMoveSent > 120) {
          lastMoveSent = now;
          api("/api/live/sim/fake", { action: "update", x: pos.x, y: pos.y }).catch(() => {});
        }
      }
    });
    const stop = () => {
      if (S.dragging) {
        S.dragging = false;
        if (S.fake) {
          api("/api/live/sim/fake", { action: "update", x: S.fake.x, y: S.fake.y, moved: true })
            .then(applySnapshot).catch(() => {});
        }
      }
    };
    svg.addEventListener("pointerup", stop);
    svg.addEventListener("pointercancel", stop);
  }

  init().catch((e) => { $("#log").innerHTML = `<li><span></span><i class="k-attack"></i><span>Could not start the simulation: ${esc(e.message)}</span></li>`; });
})();
