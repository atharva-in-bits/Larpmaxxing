/* Step-by-step attack walkthrough.
 *
 * Shows how messages travel between a phone, the real tower, a fake tower and the
 * operator's 5G core, following the rogue base station walkthrough of the CafeTele
 * 5G threat model: camped on real cell -> attacker raises power -> UE reselects the
 * fake -> capture & downgrade -> man-in-the-middle, plus the detection that stops it.
 * Colours follow the same legend: legitimate flow, attack, defence.
 */
(() => {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // ------------------------------------------------------------------ layout
  const NODES = {
    phone: { x: 130, y: 270, label: "Your phone" },
    real: { x: 500, y: 105, label: "Real tower (Cell 06)" },
    fake: { x: 500, y: 435, label: "Fake tower" },
    core: { x: 870, y: 270, label: "5G core (operator)" },
  };
  // curved links between nodes (quadratic Bézier control points)
  const LINKS = {
    "phone-real": { c: [290, 120] },
    "phone-fake": { c: [290, 420] },
    "real-core": { c: [710, 120] },
    "fake-core": { c: [710, 420] },
  };
  const linkKey = (a, b) => (LINKS[`${a}-${b}`] ? `${a}-${b}` : `${b}-${a}`);
  function pointOn(a, b, t) {
    const key = linkKey(a, b), [cx, cy] = LINKS[key].c;
    const from = NODES[a], to = NODES[b];
    const u = 1 - t;
    return { x: u * u * from.x + 2 * u * t * cx + t * t * to.x, y: u * u * from.y + 2 * u * t * cy + t * t * to.y };
  }
  const pathD = (key) => {
    const [a, b] = key.split("-"), [cx, cy] = LINKS[key].c;
    return `M${NODES[a].x} ${NODES[a].y} Q${cx} ${cy} ${NODES[b].x} ${NODES[b].y}`;
  };

  // ----------------------------------------------------------------- the story
  // actions: ["msg", [hops...], label, kind] | ["set", {...state}] | ["wait", seconds]
  const LEGIT_TRAFFIC = [{ hops: ["phone", "real", "core"], kind: "legit" }];

  function buildSteps(attack, defences) {
    const steps = [
      {
        t: "Camped on the real tower",
        cap: "Your phone is connected to the real tower and talks to the operator's 5G core through it. Before trusting each other, the phone and the network both prove they know the secret key stored on the SIM card.",
        note: "Baseline: mutual authentication protects the link.",
        actions: [
          ["set", { fake: false, link: "real", relay: false, flagged: false, flows: LEGIT_TRAFFIC,
            phone: ["Connected · safe", "legit"], core: ["", ""], fakeStatus: ["", ""] }],
          ["msg", ["phone", "real", "core"], "Registration request (ID scrambled: SUCI)", "legit"],
          ["msg", ["core", "real", "phone"], "Authentication request + network's proof", "legit"],
          ["msg", ["phone", "real", "core"], "Authentication response: proof checks out ✓", "legit"],
          ["msg", ["core", "real", "phone"], "Encryption on: connected", "legit"],
        ],
      },
      {
        t: "Attacker raises power",
        cap: "A fake tower switches on. It broadcasts the same network and cell ID as the real tower, but at much higher power.",
        note: "Cell reselection favours the strongest signal, and no authentication is needed to broadcast.",
        actions: [
          ["set", { fake: true, fakeStatus: ["Copies Cell 06 · very loud", "attack"] }],
          ["msg", ["real", "phone"], "Broadcast: I'm Cell 06 (normal signal)", "legit"],
          ["msg", ["fake", "phone"], "Broadcast: I'm Cell 06 (VERY strong signal)", "attack"],
        ],
      },
      {
        t: "Phone switches to the fake",
        cap: "Your phone compares the two signals and moves to the stronger one: the fake tower. These first messages are sent before any encryption is set up.",
        note: "Initial messages occur before full security is established.",
        actions: [
          ["set", { link: "fake", flows: [], phone: ["On the fake tower", "attack"] }],
          ["msg", ["phone", "fake"], "Registration request", "attack"],
        ],
      },
    ];

    const capture = (stolenNote) => defences
      ? [["msg", ["fake", "phone"], "Identity request: send your ID unencrypted", "attack"],
        ["msg", ["phone", "fake"], "Sends only the scrambled ID (SUCI)", "defense"],
        ["set", { phone: ["ID kept secret", "defense"] }]]
      : [["msg", ["fake", "phone"], "Identity request: send your ID unencrypted", "attack"],
        ["msg", ["phone", "fake"], "IMSI 001-01-0123456789 in plain text", "attack"],
        ["set", { phone: [stolenNote, "attack"], fakeStatus: ["Has the phone's ID", "attack"] }]];

    if (attack === "imsi") {
      steps.push({
        t: "Capture the phone's identity",
        cap: defences
          ? "The fake asks for the phone's permanent ID in plain text. With SUCI concealment the phone sends only a scrambled ID. The fake then tries a forged security check, which fails because it doesn't have the SIM's secret key, so the phone leaves."
          : "The fake asks for the phone's permanent ID in plain text and the phone hands it over (SUCI concealment is off). Now the attacker can identify and track this person. Its forged security check still fails, so the phone leaves, but the ID is already gone.",
        note: "SUCI concealment and disabling legacy fallback defeat most IMSI catchers.",
        actions: [
          ...capture("ID stolen!"),
          ["msg", ["fake", "phone"], "Authentication request (forged proof)", "attack"],
          ["set", { phone: ["Proof is fake: leaving", "defense"] }],
          ["wait", 0.8],
          ["set", { link: "real", flows: LEGIT_TRAFFIC }],
          ["msg", ["phone", "real"], "Reconnects to the real tower", "legit"],
          ["set", { phone: [defences ? "Back on real tower · ID safe" : "Back on real tower · ID was stolen", defences ? "legit" : "attack"] }],
        ],
      });
    } else if (attack === "downgrade") {
      steps.push({
        t: "Capture & downgrade",
        cap: defences
          ? "The fake asks for the phone's ID, then tells it to move down to old 2G, where encryption is weak. The phone refuses because 2G/3G fallback is switched off."
          : "The fake grabs the phone's ID and pushes it down to old 2G. 2G encryption can be broken, so the attacker can now listen to calls and read texts.",
        note: "The rogue cell solicits identifiers and pushes the UE to 2G/3G where ciphering is weak or absent.",
        actions: [
          ...capture("ID stolen!"),
          ["msg", ["fake", "phone"], "Release: move to 2G (GSM) now", "attack"],
          ...(defences
            ? [["msg", ["phone", "fake"], "Refused: 2G is switched off on this phone", "defense"],
              ["set", { phone: ["Refused 2G", "defense"] }]]
            : [["set", { link: "2g", phone: ["On 2G: calls can be intercepted", "attack"] }]]),
        ],
      });
    } else if (attack === "mitm") {
      steps.push({
        t: "Man-in-the-middle",
        cap: "The fake passes the phone's messages to the real 5G core, pretending to be the phone. The real network's security check goes through untouched, so it passes. Then the fake switches encryption off, and everything the phone sends goes through the attacker in plain text.",
        note: "The attacker relays between UE and core, eavesdropping or selectively dropping traffic.",
        actions: [
          ["set", { relay: true, fakeStatus: ["Relaying everything", "attack"] }],
          ["msg", ["fake", "core"], "Registration request (pretending to be the phone)", "attack"],
          ["msg", ["core", "fake", "phone"], "Authentication request (real, relayed)", "attack"],
          ["msg", ["phone", "fake", "core"], "Authentication response ✓ (relayed)", "attack"],
          ["msg", ["fake", "phone"], "Security mode: encryption OFF", "attack"],
          ["set", { flows: [{ hops: ["phone", "fake", "core"], kind: "attack" }], phone: ["Traffic readable by attacker", "attack"] }],
          ["wait", 2],
        ],
      });
    } else {
      steps.push({
        t: "Lock the phone out",
        cap: "The fake rejects the phone with a message saying it is banned from 5G. The phone believes it and stops looking for service, so it can't make calls or use data.",
        note: "Denial of service: a single forged reject can knock a phone offline.",
        actions: [
          ["msg", ["fake", "phone"], "Registration reject #7: 5G not allowed", "attack"],
          ["set", { link: "none", phone: ["No service", "attack"] }],
          ["wait", 1],
        ],
      });
    }

    if (defences) {
      steps.push({
        t: "Detected & blocked",
        cap: "Phones report what they see. A signal far too strong for that cell, failed security checks and odd requests add up. The detector in the 5G core flags the fake tower and warns phones to stay away from it.",
        note: "False base station detection (TS 33.501) using UE measurement reports.",
        actions: [
          ["set", { link: "real", flows: [], relay: false }],
          ["msg", ["phone", "real", "core"], "Report: Cell 06 too strong here, security check failed", "defense"],
          ["set", { core: ["Detector: fake tower · HIGH RISK", "defense"], flagged: true, fakeStatus: ["Flagged and avoided", "defense"] }],
          ["msg", ["core", "real", "phone"], "Warning: ignore the fake Cell 06", "defense"],
          ["set", { flows: LEGIT_TRAFFIC, phone: ["Safe on the real tower", "legit"] }],
          ["wait", 1.5],
        ],
      });
    } else {
      steps.push({
        t: "Nobody notices",
        cap: "With the defences off, nothing reports the fake tower and nothing warns the phone. The attack keeps working for as long as the fake tower is switched on.",
        note: "Turn the defences on to see how the same attack gets stopped.",
        actions: [
          ["set", { fakeStatus: ["Still running, unnoticed", "attack"] }],
          ["wait", 2.5],
        ],
      });
    }
    return steps;
  }

  // ------------------------------------------------------------------ engine
  const fresh = () => ({ fake: false, link: "real", relay: false, flagged: false, flows: [],
    phone: ["", ""], core: ["", ""], fakeStatus: ["", ""] });
  const W = {
    attack: "imsi", defences: true, steps: [], step: 0, action: 0, state: fresh(),
    anim: null, wait: 0, hold: 0, playing: true, done: false, time: 0, log: [], speed: 1,
  };
  const HOP_SECONDS = 1.1;
  const HOLD_SECONDS = 2.4;

  function rebuild(keepStep) {
    W.steps = buildSteps(W.attack, W.defences);
    goStep(keepStep ? Math.min(W.step, W.steps.length - 1) : 0);
  }

  // jump to the start of a step: replay the state changes of all earlier steps instantly
  function goStep(i) {
    W.step = Math.max(0, Math.min(i, W.steps.length - 1));
    W.state = fresh();
    for (let s = 0; s < W.step; s++) {
      for (const a of W.steps[s].actions) if (a[0] === "set") Object.assign(W.state, a[1]);
    }
    W.action = 0; W.anim = null; W.wait = 0; W.hold = 0; W.done = false; W.log = [];
    renderPanel();
  }

  function tick(dt) {
    W.time += dt;
    const step = W.steps[W.step];
    if (W.anim) {
      W.anim.p += dt / (HOP_SECONDS * (W.anim.hops.length - 1));
      if (W.anim.p >= 1) { W.log.push(W.anim); W.anim = null; W.action++; renderPanel(); }
      return;
    }
    if (W.wait > 0) { W.wait -= dt; if (W.wait <= 0) W.action++; return; }
    if (W.action < step.actions.length) {
      const a = step.actions[W.action];
      if (a[0] === "set") { Object.assign(W.state, a[1]); W.action++; }
      else if (a[0] === "wait") W.wait = a[1];
      else W.anim = { hops: a[1], label: a[2], kind: a[3], p: 0 };
      return;
    }
    // step finished: hold for a moment, then move on
    if (!W.done) { W.done = true; W.hold = 0; renderPanel(); }
    if (!W.playing) return;
    W.hold += dt;
    if (W.hold >= HOLD_SECONDS && W.step < W.steps.length - 1) goStep(W.step + 1);
    else if (W.hold >= HOLD_SECONDS && W.step === W.steps.length - 1) { W.playing = false; renderPanel(); }
  }

  // ----------------------------------------------------------------- drawing
  const COLOR = { legit: "var(--link-legit)", attack: "var(--link-attack)", defense: "var(--link-defense)" };

  function towerSVG(x, y, cls) {
    return `<g class="${cls}" transform="translate(${x},${y})">
      <path d="M0 -34 L-15 14 M0 -34 L15 14 M-9 -8 L9 -8" stroke="currentColor" stroke-width="5" fill="none" stroke-linecap="round"/>
      <circle cy="-37" r="6" fill="currentColor"/>
      <path d="M-15 -50 a21 21 0 0 1 30 0 M-24 -60 a33 33 0 0 1 48 0" stroke="currentColor" stroke-width="3.5" fill="none" stroke-linecap="round"/>
    </g>`;
  }

  function badge(x, y, [text, kind]) {
    if (!text) return "";
    const w = text.length * 8.6 + 26;
    x = Math.max(w / 2 + 8, Math.min(1000 - w / 2 - 8, x));   // keep it inside the picture
    return `<g class="wt-badge ${kind}" transform="translate(${x},${y})"><rect x="${-w / 2}" y="-15" width="${w}" height="30" rx="15"/>
      <text y="5" text-anchor="middle">${esc(text)}</text></g>`;
  }

  function draw() {
    const st = W.state, t = W.time;
    let g = "";
    // links
    for (const key of Object.keys(LINKS)) {
      let cls = "wt-link";
      if (key === "phone-real" && st.link === "real") cls += " legit on";
      if (key === "phone-fake" && st.link === "fake") cls += " attack on";
      if (key === "phone-fake" && st.link === "2g") cls += " down on";
      if (key === "real-core") cls += " legit backhaul";
      if (key === "fake-core" && st.relay) cls += " attack on";
      if (key.includes("fake") && !st.fake) cls += " ghost";
      g += `<path class="${cls}" d="${pathD(key)}"/>`;
    }
    // continuous traffic: small dots travelling along the active route, both ways
    for (const f of st.flows) {
      for (let h = 0; h < f.hops.length - 1; h++) {
        for (let k = 0; k < 3; k++) {
          const up = ((t * 0.45 + k / 3) % 1), down = ((t * 0.45 + k / 3 + 0.16) % 1);
          const p1 = pointOn(f.hops[h], f.hops[h + 1], up), p2 = pointOn(f.hops[h + 1], f.hops[h], down);
          g += `<circle cx="${p1.x.toFixed(1)}" cy="${p1.y.toFixed(1)}" r="5" fill="${COLOR[f.kind]}" opacity=".75"/>`;
          g += `<circle cx="${p2.x.toFixed(1)}" cy="${p2.y.toFixed(1)}" r="5" fill="${COLOR[f.kind]}" opacity=".45"/>`;
        }
      }
    }
    // nodes
    const P = NODES.phone, R = NODES.real, F = NODES.fake, C = NODES.core;
    g += `<g class="wt-node phone ${st.link === "none" ? "off" : ""}" transform="translate(${P.x},${P.y})">
      <rect x="-24" y="-40" width="48" height="80" rx="9"/><rect class="screen" x="-18" y="-31" width="36" height="58" rx="3"/>
      <circle cy="33" r="3" class="btn"/></g>`;
    g += towerSVG(R.x, R.y, "wt-node tower");
    if (st.fake) {
      for (let i = 0; i < 3; i++) {
        const r = 40 + ((t * 40 + i * 35) % 105);
        g += `<circle class="wt-ring" cx="${F.x}" cy="${F.y - 20}" r="${r.toFixed(1)}" opacity="${Math.max(0, 0.6 - r / 175).toFixed(2)}"/>`;
      }
    }
    g += towerSVG(F.x, F.y, `wt-node fake ${st.fake ? "" : "ghost"}`);
    if (st.flagged) g += `<g transform="translate(${F.x + 34},${F.y - 62})"><circle r="17" class="wt-flag"/><path d="M-7 -7 7 7 M7 -7 -7 7" stroke="#fff" stroke-width="4" stroke-linecap="round"/></g>`;
    g += `<g class="wt-node core" transform="translate(${C.x},${C.y})"><rect x="-78" y="-46" width="156" height="92" rx="14"/>
      <text class="title" y="-6" text-anchor="middle">5G core</text><text y="20" text-anchor="middle">operator</text></g>`;
    // labels
    g += `<text class="wt-label" x="${P.x}" y="${P.y + 66}" text-anchor="middle">${NODES.phone.label}</text>`;
    g += `<text class="wt-label" x="${R.x}" y="${R.y + 42}" text-anchor="middle">${NODES.real.label}</text>`;
    g += `<text class="wt-label ${st.fake ? "" : "ghost"}" x="${F.x}" y="${F.y + 42}" text-anchor="middle">${st.fake ? NODES.fake.label : "(no fake tower yet)"}</text>`;
    g += `<text class="wt-label" x="${C.x}" y="${C.y + 74}" text-anchor="middle">${NODES.core.label}</text>`;
    g += badge(P.x, P.y + 98, st.phone);
    g += badge(F.x, F.y + 74, st.fake ? st.fakeStatus : ["", ""]);
    g += badge(C.x, C.y + 106, st.core);
    // the message currently travelling
    if (W.anim) {
      const segs = W.anim.hops.length - 1, pos = Math.min(W.anim.p * segs, segs - 1e-6);
      const i = Math.floor(pos), pt = pointOn(W.anim.hops[i], W.anim.hops[i + 1], pos - i);
      const w = Math.min(420, W.anim.label.length * 8.2 + 34);
      const lx = Math.max(w / 2 + 6, Math.min(1000 - w / 2 - 6, pt.x));
      g += `<circle cx="${pt.x.toFixed(1)}" cy="${pt.y.toFixed(1)}" r="11" fill="${COLOR[W.anim.kind]}" class="wt-packet"/>`;
      g += `<g class="wt-msg ${W.anim.kind}" transform="translate(${lx.toFixed(1)},${(pt.y - 34).toFixed(1)})">
        <rect x="${-w / 2}" y="-17" width="${w}" height="34" rx="9"/><text y="5" text-anchor="middle">${esc(W.anim.label)}</text></g>`;
    }
    $("#wtSvg").innerHTML = g;
  }

  // ------------------------------------------------------------------ panel
  function renderPanel() {
    const step = W.steps[W.step];
    $("#wtSteps").innerHTML = W.steps.map((s, i) => `<li class="${i < W.step ? "done" : i === W.step ? "active" : ""}">
      <button data-go="${i}"><span class="n">${i + 1}</span>${esc(s.t)}</button></li>`).join("");
    $("#wtTitle").textContent = `Step ${W.step + 1} of ${W.steps.length}: ${step.t}`;
    $("#wtCap").textContent = step.cap;
    $("#wtNote").textContent = step.note;
    $("#wtMsgs").innerHTML = W.log.length
      ? W.log.map((m) => `<li><i class="k-${m.kind}"></i><span><b>${esc(m.hops.map(nodeName).join(" → "))}</b>${esc(m.label)}</span></li>`).join("")
      : `<li class="empty">Messages appear here as they travel.</li>`;
    $("#wtPlay").textContent = W.playing ? "Pause" : (W.step === W.steps.length - 1 && W.done ? "Replay" : "Play");
    $("#wtPrev").disabled = W.step === 0;
    $("#wtNext").disabled = W.step === W.steps.length - 1;
  }
  const nodeName = (n) => ({ phone: "Phone", real: "Real tower", fake: "Fake tower", core: "5G core" }[n]);

  // -------------------------------------------------------------------- loop
  let last = performance.now();
  function frame(now) {
    const dt = Math.min(0.1, (now - last) / 1000) * W.speed;
    last = now;
    if (!document.getElementById("view-walk").hidden) {
      if (W.playing) tick(dt);
      draw();
    }
    requestAnimationFrame(frame);
  }

  function bind() {
    document.querySelectorAll("[data-wt-attack]").forEach((b) => b.addEventListener("click", () => {
      W.attack = b.dataset.wtAttack;
      document.querySelectorAll("[data-wt-attack]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      W.playing = true; rebuild(false);
    }));
    $("#wtDefences").addEventListener("change", (e) => { W.defences = e.target.checked; W.playing = true; rebuild(false); });
    $("#wtPlay").addEventListener("click", () => {
      if (!W.playing && W.step === W.steps.length - 1 && W.done) { W.playing = true; goStep(0); return; }
      W.playing = !W.playing; renderPanel();
    });
    $("#wtPrev").addEventListener("click", () => { W.playing = true; goStep(W.step - 1); });
    $("#wtNext").addEventListener("click", () => { W.playing = true; goStep(W.step + 1); });
    $("#wtRestart").addEventListener("click", () => { W.playing = true; goStep(0); });
    $("#wtSteps").addEventListener("click", (e) => { const b = e.target.closest("[data-go]"); if (b) { W.playing = true; goStep(Number(b.dataset.go)); } });
    // tabs: step-by-step walkthrough / city simulation
    document.querySelectorAll("[data-view]").forEach((b) => b.addEventListener("click", () => {
      for (const t of document.querySelectorAll("[data-view]")) {
        const on = t === b;
        t.classList.toggle("active", on);
        t.setAttribute("aria-selected", String(on));
        document.getElementById(`view-${t.dataset.view}`).hidden = !on;
      }
    }));
    $("#wtSpeed").addEventListener("click", () => {
      W.speed = W.speed === 1 ? 2 : 1;
      $("#wtSpeed").textContent = `Speed ${W.speed}×`;
    });
  }

  bind();
  rebuild(false);
  requestAnimationFrame(frame);
  window.walkthrough = W;   // handy for debugging and the browser test
})();
