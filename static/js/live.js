/* Live simulation: phones moving through a 5G network, an optional fake base
 * station, and the detector (the same Python rules engine as the analysis
 * dashboard, called through /api/live/analyze) deciding whether a cell is fake.
 *
 * The attack follows the steps of the CafeTele rogue base station walkthrough:
 * camped on real cell -> attacker raises power -> UE reselects the fake ->
 * capture & downgrade -> man-in-the-middle. Defences: SUCI concealment,
 * disabling 2G/3G fallback, and fake base station detection from UE reports.
 */
(() => {
  "use strict";

  const $ = (s) => document.querySelector(s);
  // only touch the DOM when the markup actually changed (keeps clicks working)
  const setHTML = (el, html) => { if (el._html !== html) { el.innerHTML = html; el._html = html; } };
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // --- model constants (same radio model as the Python simulator) ---
  const KM = 100;                       // SVG px per km
  const AREA = { w: 12, h: 9 };
  const CORE = { x: 1310, y: 450 };
  const HOME_PLMN = "001-01", PARTNER_PLMN = "001-02";
  const PRIORITY_DB = 3;                // reselection priority bonus per step
  const HYSTERESIS_DB = 4;              // a new cell must be this much better
  const FLOOR_DBM = -125;
  const REPORT_EVERY = 1.4;             // seconds between a phone's reports
  const WINDOW_S = 40;                  // the detector looks at the last 40 s
  const N_PHONES = 10;
  const BAR_SECONDS = 25;               // phone ignores a cell after failed auth

  const pathLoss = (d) => 128.1 + 37.6 * Math.log10(Math.max(d, 0.035));
  const dist = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);
  const gauss = () => { let u = 0, v = 0; while (!u) u = Math.random(); while (!v) v = Math.random(); return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v); };
  const rand = (a, b) => a + Math.random() * (b - a);
  const clock = (t) => `${Math.floor(t / 60)}:${String(Math.floor(t % 60)).padStart(2, "0")}`;

  const ATTACKS = {
    imsi: { name: "IMSI catcher", lure: "steal phone identities" },
    downgrade: { name: "Downgrade attack", lure: "push phones to 2G" },
    mitm: { name: "Man-in-the-middle", lure: "relay and read traffic" },
    dos: { name: "Denial of service", lure: "lock phones out of 5G" },
  };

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

  const S = {
    cells: [], phones: [], fake: null, t: 0, speed: 1, playing: true,
    timers: [], obs: [], particles: [], bubbles: [], selected: null, userPicked: false,
    verdict: null, analyzing: false, lastAnalyze: 0, detectorError: false, openStep: null, report: null,
    stats: null,
  };
  const defs = () => ({ suci: $("#defSuci").checked, block2g: $("#def2g").checked, detect: $("#defDetect").checked });
  // each counter is a set of phone ids, so a phone caught twice still counts once
  const newStats = () => ({ lured: new Set(), captured: new Set(), protectedId: new Set(), downgraded: new Set(),
    refused2g: new Set(), intercepted: new Set(), dos: new Set(), authRejects: new Set(), blocked: false });

  // ------------------------------------------------------------------ setup
  async function init() {
    try { const t = localStorage.getItem("rbs-theme"); if (t) document.documentElement.dataset.theme = t; } catch (_) { /* no storage */ }
    const p = new URLSearchParams(location.search).get("theme");
    if (p === "light" || p === "dark") document.documentElement.dataset.theme = p;

    const reg = await (await fetch("/api/registry")).json();
    S.cells = reg.cells.map((c, i) => ({
      key: `${c.plmn}|${c.nci}`, name: c.name, partner: c.plmn !== HOME_PLMN,
      short: c.plmn === HOME_PLMN ? `Cell ${String(i + 1).padStart(2, "0")}` : `Partner ${c.name.slice(-1)}`,
      plmn: c.plmn, nci: c.nci, pci: c.pci, tac: c.tac, arfcn: c.arfcn,
      x: c.x_km, y: c.y_km, tx: c.tx_power_dbm, prio: c.reselection_priority,
    }));
    bindUI();
    restart();
    requestAnimationFrame(frame);
    showIntroOnFirstVisit();
  }

  // the welcome dialog opens once per browser; "How it works" reopens it (?intro=0 skips it)
  function showIntroOnFirstVisit() {
    if (new URLSearchParams(location.search).get("intro") === "0") return;
    let seen = false;
    try { seen = localStorage.getItem("rbs-intro-seen") === "1"; } catch (_) { /* no storage */ }
    if (!seen) openIntro();
  }
  function openIntro() {
    const dlg = $("#intro");
    if (dlg.open) return;
    if (dlg.showModal) dlg.showModal(); else dlg.setAttribute("open", "");
  }

  function restart() {
    S.t = 0; S.timers = []; S.obs = []; S.particles = []; S.bubbles = []; S.fake = null; S.verdict = null;
    S.stats = newStats(); S.selected = null; S.userPicked = false; S.report = null;
    $("#log").innerHTML = "";
    S.phones = Array.from({ length: N_PHONES }, (_, i) => {
      const ph = { id: `P${i + 1}`, n: i + 1, x: rand(0.6, AREA.w - 0.6), y: rand(0.6, AREA.h - 0.6),
        speed: rand(0.05, 0.09), serving: null, state: "normal", until: 0, busy: false, session: 0,
        barUntil: 0, shadow: {}, flow: [], nextReport: rand(0.2, REPORT_EVERY) };
      pickWaypoint(ph);
      for (const c of S.cells) ph.shadow[c.key] = gauss() * 3;
      return ph;
    });
    S.selected = S.phones[0];
    updateLaunchButton();
    log("legit", "Ten phones switched on and connected to the real network.");
    renderStaticMap();
  }

  function pickWaypoint(ph) { ph.wx = rand(0.5, AREA.w - 0.5); ph.wy = rand(0.5, AREA.h - 0.5); }

  // ------------------------------------------------------------- the fake cell
  function launchFake() {
    const attack = document.querySelector("input[name=attack]:checked").value;
    const clone = $("#cloneChk").checked;
    // put it close to the busiest middle of the map, next to a real cell
    const centre = { x: AREA.w / 2, y: AREA.h / 2 };
    const near = S.cells.filter((c) => !c.partner).sort((a, b) => dist(a, centre) - dist(b, centre))[0];
    const pos = { x: Math.min(AREA.w - 0.5, near.x + 1.1), y: Math.min(AREA.h - 0.5, near.y + 0.8) };
    const copied = S.cells.filter((c) => !c.partner).sort((a, b) => dist(a, pos) - dist(b, pos))[0];
    S.fake = {
      fake: true, key: "FAKE", attack, clone: clone ? copied : null, x: pos.x, y: pos.y,
      boost: Number($("#powerRange").value), relay: false, since: S.t,
      plmn: HOME_PLMN,
      nci: clone ? copied.nci : 0x3ABCD * 16384 + 9,
      pci: clone ? copied.pci : 917, tac: copied.tac, arfcn: copied.arfcn,
      prio: 5,
    };
    S.fake.short = "Fake cell";
    for (const ph of S.phones) ph.shadow.FAKE = gauss() * 3;
    S.stats = newStats();
    S.report = { attack, since: S.t, caughtAt: null };
    updateLaunchButton();
    log("attack", clone
      ? `A fake base station switched on next to ${copied.short}, copying its ID and transmitting at ${powerWord(S.fake.boost).toLowerCase()} power. Goal: ${ATTACKS[attack].lure}.`
      : `A fake base station switched on with a made-up cell ID, transmitting at ${powerWord(S.fake.boost).toLowerCase()} power. Goal: ${ATTACKS[attack].lure}.`);
    renderStaticMap();
  }

  function removeFake() {
    if (!S.fake) return;
    S.fake = null;
    for (const ph of S.phones) {
      if (ph.serving && ph.serving.fake) { ph.serving = null; ph.busy = false; ph.session++; if (ph.state !== "down" && ph.state !== "off") ph.state = "normal"; }
    }
    log("info", "The fake base station switched off.");
    updateLaunchButton();
    renderStaticMap();
  }

  const fp = (st) => `${st.plmn}|${st.nci}|${st.pci}|${st.tac}|${st.arfcn}`;
  const stations = () => (S.fake ? S.cells.concat([S.fake]) : S.cells);
  const txPower = (st) => (st.fake ? 24 + st.boost : st.tx);
  const fakeBlocked = () => !!(S.fake && defs().detect && S.verdict && S.verdict.fakeFlagged);

  // ----------------------------------------------------------------- phones
  function measure(ph) {
    const out = [];
    for (const st of stations()) {
      const rsrp = txPower(st) - pathLoss(dist(ph, st)) + (ph.shadow[st.key] || 0) + gauss();
      if (rsrp >= FLOOR_DBM) out.push({ st, rsrp, rank: rsrp + PRIORITY_DB * st.prio });
    }
    return out;
  }

  function phoneReport(ph) {
    if (ph.state === "down" || ph.state === "off") {
      if (S.t < ph.until) return;   // on 2G or out of service: no 5G reports
      const was = ph.state;
      ph.state = "normal"; ph.serving = null;
      log("defense", was === "down" ? `Phone ${ph.n} came back to 5G from 2G.` : `Phone ${ph.n}'s lock-out timer ran out; it is looking for 5G again.`);
      say(ph, was === "down" ? "Back on 5G" : "Trying 5G again", "defense");
    }
    if (ph.busy) return;
    const meas = measure(ph);
    if (!meas.length) return;
    const blocked = fakeBlocked();
    const usable = meas.filter((m) => (m.st.plmn === HOME_PLMN || m.st.plmn === PARTNER_PLMN)
      && !(m.st.fake && (blocked || S.t < ph.barUntil)));
    const best = usable.reduce((a, m) => (!a || m.rank > a.rank ? m : a), null);
    const cur = meas.find((m) => m.st === ph.serving);
    const curUsable = cur && usable.includes(cur);

    if (best && (!curUsable || best.rank > cur.rank + HYSTERESIS_DB)) {
      if (cur && cur.st.fake && !curUsable) {
        log("defense", `The network told Phone ${ph.n} to stay away from the flagged fake cell; it moved to ${best.st.short}.`);
        say(ph, "Warned! Back to safety", "defense");
        S.stats.blocked = true;
      }
      if (best.st.fake) attackFlow(ph, best); else legitAttach(ph, best);
    } else if (cur) {
      report(ph, cur, "camp");
    }
    // measurement report about the strongest other cell (the operator sees these)
    const others = meas.filter((m) => m.st !== ph.serving).sort((a, b) => b.rsrp - a.rsrp);
    if (others.length && Math.random() < 0.7) report(ph, others[0], "measurement");
  }

  function report(ph, m, event, extra = {}) {
    const st = m.st;
    S.obs.push({
      _t: S.t, step: Math.floor(S.t), ue_id: ph.id, ue_x_km: +ph.x.toFixed(3), ue_y_km: +ph.y.toFixed(3), event,
      plmn: st.plmn, nci: st.nci, pci: st.pci, tac: st.tac, arfcn: st.arfcn,
      rsrp_dbm: +m.rsrp.toFixed(1), reselection_priority: st.prio,
      auth_result: "not_attempted", cipher_alg: null, integrity_alg: null, identity_request: "none",
      reject_cause: null, redirect_rat: null, emergency: 0, ...extra,
    });
  }

  // a message in the selected phone's conversation: plain words plus the real 3GPP message name
  function flow(ph, kind, dir, text, tech = "") {
    ph.flow.push({ t: S.t, kind, dir, text, tech });
    if (ph.flow.length > 30) ph.flow.shift();
    if (ph.serving) pulse(ph, ph.serving, kind);
  }

  // a short speech bubble above a phone on the map
  function say(ph, text, kind) {
    S.bubbles = S.bubbles.filter((b) => b.ph !== ph);
    S.bubbles.push({ ph, text, kind, t0: S.t, dur: 3.2 });
  }

  function pulse(ph, st, kind) { S.particles.push({ ph, st, kind, t0: S.t, dur: 0.6 }); }

  // run a list of steps with a pause between them; stop if the phone has moved on
  function script(ph, steps, gap = 0.7) {
    const session = ++ph.session;
    ph.busy = true;
    steps.forEach((fn, i) => S.timers.push({ at: S.t + gap * (i + 1), fn: () => { if (ph.session === session) fn(); } }));
    S.timers.push({ at: S.t + gap * (steps.length + 1), fn: () => { if (ph.session === session) ph.busy = false; } });
  }

  function legitAttach(ph, m) {
    const prev = ph.serving;
    ph.serving = m.st; ph.state = "normal"; ph.session++; ph.busy = false;
    const c = m.st.short;
    if (prev && prev.fake) log("defense", `Phone ${ph.n} is back on ${c} (real cell).`);
    flow(ph, "legit", `Phone → ${c}`, "Hi, I'd like to join. Here's my ID, scrambled so only my operator can read it.", "Registration Request (SUCI)");
    script(ph, [
      () => flow(ph, "legit", `${c} → Phone`, "Prove you're a real SIM card. Here's a puzzle, plus proof that I'm the real network.", "Authentication Request (RAND, AUTN)"),
      () => flow(ph, "legit", `Phone`, "Checks the proof: only the real operator knows my SIM's secret key. It's genuine!", "AUTN verified"),
      () => flow(ph, "legit", `${c} → Phone`, "Let's switch on encryption, so nobody can read or change our messages.", "Security Mode Command (NEA2/NIA2)"),
      () => { flow(ph, "legit", `${c} → Phone`, "Welcome, you're connected.", "Registration Accept"); report(ph, m, "attach", { auth_result: "success", cipher_alg: "NEA2", integrity_alg: "NIA2" }); },
    ], 0.35);
  }

  function attackFlow(ph, m) {
    const f = S.fake, d = defs();
    ph.serving = f; ph.state = "fake";
    S.stats.lured.add(ph.id);
    say(ph, "Ooh, a strong signal!", "attack");
    if (!S.userPicked && S.stats.lured.size === 1) S.selected = ph;
    log("attack", f.clone
      ? `Phone ${ph.n} switched to the fake cell. It looks like ${f.clone.short} but is much stronger.`
      : `Phone ${ph.n} switched to the fake cell because it had the strongest signal.`);
    flow(ph, "attack", "Phone → Fake cell", "Hi, I'd like to join. (It doesn't know this tower is fake.)", "Registration Request");

    const askIdentity = () => {
      flow(ph, "attack", "Fake cell → Phone", "Tell me your permanent ID, without scrambling it.", "Identity Request (null scheme)");
    };
    const answerIdentity = () => {
      if (d.suci) {
        flow(ph, "defense", "Phone → Fake cell", "Sends its ID scrambled anyway. The fake can't read it.", "Identity Response (SUCI)");
        S.stats.protectedId.add(ph.id);
        say(ph, "My ID stays secret", "defense");
        log("defense", `SUCI concealment kept Phone ${ph.n}'s identity hidden from the fake cell.`);
      } else {
        flow(ph, "attack", "Phone → Fake cell", "Sends its real ID in plain text. The attacker now knows who this phone belongs to.", "Identity Response (SUPI/IMSI in clear)");
        S.stats.captured.add(ph.id);
        say(ph, "My ID was stolen!", "attack");
        log("attack", `The fake cell captured Phone ${ph.n}'s permanent identity (SUCI concealment is off).`);
      }
    };
    const leave = (why) => { ph.barUntil = S.t + BAR_SECONDS; ph.serving = null; ph.state = "normal"; ph.busy = false; ph.session++; if (why) log("defense", why); };

    if (f.attack === "imsi") {
      script(ph, [
        askIdentity,
        answerIdentity,
        () => flow(ph, "attack", "Fake cell → Phone", "Prove you're a real SIM. (Its own proof is made up: it doesn't have the secret key.)", "Authentication Request (forged AUTN)"),
        () => {
          flow(ph, "defense", "Phone", "The proof doesn't check out. This tower is fake, so I'm leaving.", "Authentication Failure (MAC failure)");
          report(ph, m, "attach", { identity_request: "supi_cleartext", auth_result: "mac_failure" });
          S.stats.authRejects.add(ph.id);
          say(ph, "That tower is fake!", "defense");
          leave(`Phone ${ph.n} rejected the fake cell after its authentication check failed.`);
        },
      ]);
    } else if (f.attack === "downgrade") {
      script(ph, [
        askIdentity,
        answerIdentity,
        () => flow(ph, "attack", "Fake cell → Phone", "Go away and use the old 2G network instead.", "RRC Release, redirect to GSM"),
        () => {
          report(ph, m, "attach", { identity_request: "supi_cleartext", redirect_rat: "GSM" });
          if (d.block2g) {
            flow(ph, "defense", "Phone", "No thanks. 2G is switched off on this phone because it's not safe.", "Legacy RAT disabled");
            S.stats.refused2g.add(ph.id);
            say(ph, "No 2G for me", "defense");
            leave(`Phone ${ph.n} refused to drop to 2G.`);
          } else {
            flow(ph, "attack", "Phone", "Moves to 2G. Its calls and texts now use old encryption that attackers can break.", "Camped on GSM");
            ph.state = "down"; ph.until = S.t + 18; ph.busy = false; ph.session++;
            S.stats.downgraded.add(ph.id);
            say(ph, "Stuck on 2G", "attack");
            log("attack", `Phone ${ph.n} was pushed down to 2G, where its calls and texts can be intercepted.`);
          }
        },
      ]);
    } else if (f.attack === "mitm") {
      script(ph, [
        () => { f.relay = true; flow(ph, "attack", "Fake cell → 5G core", "Passes the phone's request to the real network, pretending to be the phone.", "Relayed Registration Request"); },
        () => flow(ph, "attack", "5G core → Fake → Phone", "Passes the real network's security puzzle back to the phone.", "Relayed Authentication Request"),
        () => flow(ph, "attack", "Phone", "The proof checks out, because it really came from the real network.", "AUTN verified"),
        () => flow(ph, "attack", "Fake cell → Phone", "Let's not bother with encryption.", "Security Mode Command (NEA0/NIA0)"),
        () => {
          flow(ph, "attack", "Phone", "Agrees. Everything it sends now passes through the attacker, unencrypted.", "Security Mode Complete");
          report(ph, m, "attach", { auth_result: "success", cipher_alg: "NEA0", integrity_alg: "NIA0" });
          ph.state = "mitm"; S.stats.intercepted.add(ph.id);
          say(ph, "Someone is listening", "attack");
          log("attack", `Phone ${ph.n} is now talking through the attacker (man-in-the-middle).`);
        },
      ]);
    } else {
      script(ph, [
        () => flow(ph, "attack", "Fake cell → Phone", "You're not allowed on 5G. Go away.", "Registration Reject, cause #7"),
        () => {
          flow(ph, "attack", "Phone", "Believes it and stops trying, so it has no service for a while.", "5GS services barred");
          report(ph, m, "attach", { reject_cause: 7 });
          ph.state = "off"; ph.until = S.t + 15; ph.serving = null; ph.busy = false; ph.session++;
          S.stats.dos.add(ph.id);
          say(ph, "No service!", "attack");
          log("attack", `Phone ${ph.n} was locked out of 5G by a fake reject message.`);
        },
      ]);
    }
  }

  // --------------------------------------------------------------- detector
  async function analyze() {
    S.analyzing = true;
    const recent = S.obs.filter((o) => S.t - o._t <= WINDOW_S).slice(-500);
    S.obs = S.obs.filter((o) => S.t - o._t <= WINDOW_S);
    try {
      const res = await fetch("/api/live/analyze", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ observations: recent.map(({ _t, ...o }) => o) }) });
      if (!res.ok) throw new Error(res.statusText);
      const data = await res.json();
      const flagged = data.cells.filter((c) => c.is_alert);
      const fakeFp = S.fake ? fp(S.fake) : null;
      const fakeCell = fakeFp ? data.cells.find((c) => c.fingerprint === fakeFp) : null;
      const wasFlagged = S.verdict && S.verdict.fakeFlagged;
      S.verdict = { reports: recent.length, flagged, fakeCell, fakeFlagged: !!(fakeCell && fakeCell.is_alert) };
      S.detectorError = false;
      if (S.verdict.fakeFlagged && S.report && S.report.caughtAt === null) S.report.caughtAt = S.t;
      if (S.verdict.fakeFlagged && !wasFlagged) {
        log("defense", `Detector: the fake cell is ${fakeCell.classification.toLowerCase()}. The network is warning phones to avoid it.`);
        for (const ph of S.phones) if (ph.serving && ph.serving.fake) ph.busy = false;
      }
    } catch (_) {
      S.detectorError = true;
    }
    S.analyzing = false;
  }

  // ------------------------------------------------------------------- loop
  let last = performance.now(), lastUi = 0;
  function frame(now) {
    const dtReal = Math.min(0.1, (now - last) / 1000);
    last = now;
    if (S.playing) step(dtReal * S.speed);
    if (S.playing && defs().detect && !S.analyzing && now - S.lastAnalyze > 1200) { S.lastAnalyze = now; analyze(); }
    if (!defs().detect) S.verdict = null;
    renderDynamic();
    if (now - lastUi > 400) { lastUi = now; renderPanels(); }
    requestAnimationFrame(frame);
  }

  function step(dt) {
    S.t += dt;
    if (S.obs.length > 3000) S.obs = S.obs.filter((o) => S.t - o._t <= WINDOW_S);
    for (const ph of S.phones) {
      const dx = ph.wx - ph.x, dy = ph.wy - ph.y, d = Math.hypot(dx, dy);
      if (d < 0.05) pickWaypoint(ph);
      else { const s = Math.min(d, ph.speed * dt); ph.x += (dx / d) * s; ph.y += (dy / d) * s; }
      ph.nextReport -= dt;
      if (ph.nextReport <= 0) { ph.nextReport = REPORT_EVERY * rand(0.8, 1.2); phoneReport(ph); }
    }
    S.timers.sort((a, b) => a.at - b.at);
    while (S.timers.length && S.timers[0].at <= S.t) S.timers.shift().fn();
    S.particles = S.particles.filter((p) => S.t - p.t0 < p.dur);
    S.bubbles = S.bubbles.filter((b) => S.t - b.t0 < b.dur);
    if (S.fake && S.fake.relay && !S.phones.some((p) => p.state === "mitm" || (p.busy && p.serving === S.fake))) S.fake.relay = false;
  }

  // --------------------------------------------------------------- drawing
  const px = (v) => (v * KM).toFixed(1);
  const towerGlyph = (cls, x, y, label, attrs = "") => `
    <g class="${cls}" ${attrs} transform="translate(${px(x)},${px(y)})">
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
    g += `<g data-core="1"><rect class="core-box" x="${CORE.x - 70}" y="${CORE.y - 45}" width="140" height="90" rx="12"/>
          <text class="core-text" x="${CORE.x}" y="${CORE.y - 4}" text-anchor="middle">5G core</text>
          <text x="${CORE.x}" y="${CORE.y + 22}" text-anchor="middle">operator</text></g>`;
    for (const c of S.cells) {
      g += towerGlyph(c.partner ? "tower partner" : "tower", c.x, c.y, c.short, `data-tower="${c.key}"`)
        .replace("</g>", `<rect x="-24" y="-48" width="48" height="90" fill="transparent"/></g>`);
    }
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
    for (const p of S.particles) {
      const k = (S.t - p.t0) / p.dur;
      const x = p.ph.x + (p.st.x - p.ph.x) * k, y = p.ph.y + (p.st.y - 0.26 - p.ph.y) * k;
      const col = p.kind === "attack" ? "var(--link-attack)" : p.kind === "defense" ? "var(--link-defense)" : "var(--link-legit)";
      g += `<circle cx="${px(x)}" cy="${px(y)}" r="6" fill="${col}"/>`;
    }
    if (f) {
      const flagged = fakeBlocked();
      for (let i = 0; i < 3; i++) {
        const r = 30 + ((S.t * 45 + i * 40) % 120) * (0.6 + f.boost / 35);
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
    for (const b of S.bubbles) {
      const w = b.text.length * 10.5 + 26, x = px(b.ph.x), y = px(b.ph.y) - 70;
      const fade = Math.min(1, (b.dur - (S.t - b.t0)) * 2);
      g += `<g class="bubble ${b.kind}" opacity="${fade.toFixed(2)}" transform="translate(${x},${y})">
        <rect x="${-w / 2}" y="-20" width="${w}" height="34" rx="12"/><path d="M-7 14 0 24 7 14Z"/>
        <text y="3" text-anchor="middle">${esc(b.text)}</text></g>`;
    }
    dyn.innerHTML = g;
  }

  // ----------------------------------------------------------------- panels
  const CHAIN = [
    { t: "Camped on real cell", d: "Phones are attached to real cells and authenticate normally.",
      why: "When a phone joins, the phone and the network both prove they are genuine using a secret key stored on the SIM card. Only the real operator knows that key.",
      stop: "Nothing to stop yet: this is normal, safe operation." },
    { t: "Attacker raises power", d: "The fake cell broadcasts the same network ID, louder than the real cell.",
      why: "Anyone with a cheap software radio can broadcast a tower signal. Phones listen to every tower around them, real or not.",
      stop: "Operators can spot cells that are far too strong, or heard in places where that cell shouldn't reach." },
    { t: "Phones switch to the fake", d: "Phones pick the strongest cell, so they move to the fake one.",
      why: "Phones choose the strongest tower without asking who owns it. The first few messages are sent before encryption starts.",
      stop: "Fake cell detection: once the fake is flagged, the network tells phones to avoid it." },
    { t: "Capture & downgrade", d: "The fake asks for phone identities and pushes phones to 2G, or locks them out.",
      why: "The fake asks the phone for its permanent ID, or tells it to move to old 2G, where encryption is weak and can be broken.",
      stop: "SUCI concealment keeps the ID scrambled. Blocking 2G/3G makes phones refuse the downgrade." },
    { t: "Man-in-the-middle", d: "The fake relays traffic between phone and real network and can read it.",
      why: "The fake passes the real network's security puzzle through to the phone, so the check passes. Then it asks the phone to turn encryption off.",
      stop: "Phones and networks should refuse 'no encryption' outside emergency calls. Detection flags the cell." },
    { t: "Detected & blocked", d: "Phone reports reveal the fake; the network tells phones to avoid it.",
      why: "Phones report what they see. Failed checks, impossible signal strength and odd requests, from two or more phones, add up to an alert.",
      stop: "This is the defence." },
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

  // one plain-language sentence about what is going on, plus a hint for what to try next
  function narrate() {
    const f = S.fake, st = S.stats, d = defs();
    const n = (k) => st[k].size;
    const phones = (k) => `${n(k)} phone${n(k) === 1 ? "" : "s"}`;
    if (!f) return { kind: "", now: "Phones are connected to real towers. Every time a phone joins, the tower has to prove it is genuine.",
      next: "Try it: choose an attack and press “Launch fake base station”." };
    if (fakeBlocked()) return { kind: "safe", now: "Caught! The phones' reports gave the fake tower away, and the network told every phone to stay away from it.",
      next: "Try switching a defence off, or remove the fake and pick a different attack." };
    if (!n("lured")) return { kind: "attack", now: `A fake tower just switched on and is louder than the real ones${f.clone ? `. It pretends to be ${f.clone.short}` : ""}.`,
      next: "Watch the phones near the red tower: phones always go for the strongest signal." };
    const now = {
      imsi: d.suci ? "Phones joined the fake tower, but SUCI concealment keeps their real IDs secret. They leave as soon as its fake security check fails."
        : `The fake tower is stealing phone IDs (${phones("captured")} so far) because SUCI concealment is off.`,
      downgrade: d.block2g ? "The fake tower is trying to push phones down to old 2G, but they refuse because 2G is blocked."
        : `The fake tower pushed ${phones("downgraded")} down to 2G, where calls and texts can be listened to.`,
      mitm: `${phones("intercepted")} now use the fake tower as a middleman. It turned encryption off, so the attacker can read their traffic.`,
      dos: `The fake tower told ${phones("dos")} they are banned from 5G, so they gave up and have no service.`,
    }[f.attack];
    return { kind: "attack", now,
      next: d.detect ? "The detector is collecting phone reports. It raises the alarm once at least two phones report problems."
        : "Fake cell detection is off, so nothing stops this. Switch it back on under Defences." };
  }

  function renderPanels() {
    $("#clock").textContent = clock(S.t);
    const nar = narrate();
    $("#narrator").className = `narrator ${nar.kind}`;
    $("#narNow").textContent = nar.now;
    $("#narNext").textContent = nar.next;
    const cs = chainStates();
    setHTML($("#chain"), CHAIN.map((c, i) => `<li class="${cs[i].cls}${S.openStep === i ? " open" : ""}">
      <button class="step" data-step="${i}" aria-expanded="${S.openStep === i}"><span class="num">${cs[i].cls.includes("blocked") ? "✓" : i + 1}</span>
      <span><b>${esc(c.t)}${cs[i].tag ? `<span class="tag">· ${esc(cs[i].tag)}</span>` : ""}</b><small>${esc(c.d)}</small></span></button>
      ${S.openStep === i ? `<div class="more"><p><b>How it works:</b> ${esc(c.why)}</p><p><b>What stops it:</b> ${esc(c.stop)}</p></div>` : ""}</li>`).join(""));
    renderDetector();
    renderReport();
    renderPhones();
  }

  function renderDetector() {
    const d = defs(), v = S.verdict, box = $("#verdict");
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
    $("#scaleMarker").style.left = `${Math.min(100, score)}%`;
    $("#scaleCap").textContent = !d.detect ? "" : score > 0
      ? "The arrow adds up the warning signs phones reported. The more signs, the further right."
      : "No warning signs so far.";
    $("#detHint").textContent = d.detect ? "uses phone reports" : "";
    setHTML($("#evidence"), ev.length
      ? ev.slice(0, 6).map((i) => `<li>${esc(RULE_TEXT[i.rule] || i.detail)}<small>${i.count}×</small></li>`).join("")
      : `<li class="empty">${d.detect ? "No warning signs yet." : ""}</li>`);
  }

  // a scoreboard for the current (or last) attack
  function renderReport() {
    const r = S.report, st = S.stats;
    if (!r) {
      setHTML($("#report"), `<p class="empty">Launch a fake base station and its results will show up here.</p>`);
      $("#reportHint").textContent = "";
      return;
    }
    const n = (k) => st[k].size;
    const tiles = [["bad", n("lured"), "phones fooled"]];
    if (r.attack === "imsi" || r.attack === "downgrade") tiles.push(["bad", n("captured"), "IDs stolen"], ["good", n("protectedId"), "IDs kept secret"]);
    if (r.attack === "downgrade") tiles.push(["bad", n("downgraded"), "pushed to 2G"], ["good", n("refused2g"), "refused 2G"]);
    if (r.attack === "mitm") tiles.push(["bad", n("intercepted"), "spied on"]);
    if (r.attack === "dos") tiles.push(["bad", n("dos"), "knocked offline"]);
    const caught = r.caughtAt !== null ? `${Math.max(1, Math.round(r.caughtAt - r.since))} s` : "–";
    tiles.push([r.caughtAt !== null ? "good" : "", caught, r.caughtAt !== null ? "until caught" : (defs().detect ? "not caught yet" : "detection off")]);
    setHTML($("#report"), tiles.map(([tone, v, label]) => `<div class="tile ${tone}${v === 0 ? " zero" : ""}"><b>${v}</b><span>${esc(label)}</span></div>`).join(""));
    $("#reportHint").textContent = S.fake ? ATTACKS[r.attack].name : `${ATTACKS[r.attack].name} (ended)`;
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
      ? items.map((m) => `<li><i class="k-${m.kind}"></i><span><span class="dir">${clock(m.t)} · ${esc(m.dir)}</span>${esc(m.text)}${m.tech ? `<code class="tech">${esc(m.tech)}</code>` : ""}</span></li>`).join("")
      : `<li class="empty">No messages yet.</li>`;
    list.scrollTop = list.scrollHeight;
  }

  function log(kind, text) {
    const li = document.createElement("li");
    li.innerHTML = `<time>${clock(S.t)}</time><i class="k-${kind}"></i><span>${esc(text)}</span>`;
    const ul = $("#log");
    ul.prepend(li);
    while (ul.children.length > 80) ul.lastChild.remove();
  }

  const powerWord = (b) => (b <= 5 ? "Normal" : b <= 15 ? "Strong" : b <= 25 ? "Very strong" : "Extreme");

  function updateLaunchButton() {
    const b = $("#launchBtn");
    b.textContent = S.fake ? "Remove fake base station" : "Launch fake base station";
    b.classList.toggle("on", !!S.fake);
    document.querySelectorAll("input[name=attack]").forEach((r) => { r.disabled = !!S.fake; });
    $("#cloneChk").disabled = !!S.fake;
  }

  // ---------------------------------------------------------- map tooltips
  const phoneSentence = (ph) => ({
    normal: ph.serving ? `Connected to ${ph.serving.short}, a real tower. Safe.` : "Looking for a tower to join.",
    fake: "Connected to the fake tower!",
    mitm: "Talking through the fake tower. The attacker can read everything it sends.",
    down: "Pushed down to 2G. Its calls and texts can be listened to.",
    off: "No service: the fake tower told it that it is banned from 5G.",
  }[ph.state]);

  function tipFor(el) {
    if (el.dataset.phone) {
      const ph = S.phones.find((p) => p.id === el.dataset.phone);
      return ph && `<b>Phone ${ph.n}</b>${esc(phoneSentence(ph))}<br>Click to read its messages.`;
    }
    if (el.dataset.tower) {
      const c = S.cells.find((x) => x.key === el.dataset.tower);
      if (!c) return "";
      const n = S.phones.filter((p) => p.serving === c).length;
      return `<b>${esc(c.short)}</b>${c.partner ? "A tower of a partner network (roaming). Phones trust it too." : "A real tower run by the operator."}<br>${n} phone${n === 1 ? "" : "s"} connected.`;
    }
    if (el.dataset.fake && S.fake) {
      const n = S.phones.filter((p) => p.serving === S.fake).length;
      return `<b>Fake base station</b>${S.fake.clone ? `Pretends to be ${esc(S.fake.clone.short)}.` : "Uses a made-up tower ID."} ${n} phone${n === 1 ? "" : "s"} connected.<br>Drag it to move it.`;
    }
    if (el.dataset.core) return "<b>5G core</b>The operator's central system. It checks SIM cards and runs the fake cell detector.";
    return "";
  }

  function showTip(ev) {
    const el = ev.target.closest && ev.target.closest("[data-phone],[data-tower],[data-fake],[data-core]");
    const tip = $("#mapTip");
    const html = el ? tipFor(el) : "";
    if (!html) { hideTip(); return; }
    setHTML(tip, html);
    tip.hidden = false;
    const box = tip.parentElement.getBoundingClientRect();
    let x = ev.clientX - box.left + 16, y = ev.clientY - box.top + 16;
    if (x + tip.offsetWidth > box.width - 8) x = ev.clientX - box.left - tip.offsetWidth - 12;
    if (y + tip.offsetHeight > box.height - 8) y = ev.clientY - box.top - tip.offsetHeight - 12;
    tip.style.left = `${x}px`; tip.style.top = `${y}px`;
  }
  function hideTip() { $("#mapTip").hidden = true; }

  // ------------------------------------------------------------ experiments
  const EXPERIMENTS = {
    suci: { attack: "imsi", clone: true, suci: false, block2g: true, detect: true,
      say: "Experiment: SUCI concealment is off. Watch the phones that join the fake tower hand over their real IDs." },
    "2g": { attack: "downgrade", clone: true, suci: true, block2g: false, detect: true,
      say: "Experiment: 2G is allowed. Watch phones get pushed down to the old network (orange)." },
    blind: { attack: "mitm", clone: true, suci: true, block2g: true, detect: false,
      say: "Experiment: fake cell detection is off. Nothing warns the phones, so the attacker keeps listening." },
    madeup: { attack: "imsi", clone: false, suci: true, block2g: true, detect: true,
      say: "Experiment: the fake tower uses a made-up ID. The detector knows every real tower, so this one stands out." },
  };

  function runExperiment(key) {
    const e = EXPERIMENTS[key];
    restart();
    document.querySelector(`input[name=attack][value=${e.attack}]`).checked = true;
    $("#cloneChk").checked = e.clone;
    $("#defSuci").checked = e.suci;
    $("#def2g").checked = e.block2g;
    $("#defDetect").checked = e.detect;
    if (!S.playing) $("#playBtn").click();
    log("info", e.say);
    S.timers.push({ at: S.t + 3, fn: launchFake });
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  // ------------------------------------------------------------- glossary
  const TERMS = {
    suci: ["SUCI", "The phone's permanent ID, scrambled with the operator's public key. Only the real operator can unscramble it, so a fake tower learns nothing."],
    imsi: ["IMSI / SUPI", "The permanent ID of a SIM card. Anyone who learns it can track who you are and where you go. An IMSI catcher is a fake tower built to collect these IDs."],
    "2g": ["2G / 3G", "Older mobile networks. 2G's encryption can be broken, and the network never proves it is genuine, which is why attackers try to push phones onto it."],
    mitm: ["Man-in-the-middle", "The attacker sits between your phone and the real network, passing messages along while reading or changing them."],
    dos: ["Denial of service", "Stopping you from using the network at all. Here the fake tower sends a message saying the phone is banned from 5G."],
    cell: ["Cell / base station", "A mobile phone tower. Each one broadcasts an ID so phones know which network it belongs to, but nothing stops a fake tower from copying that ID."],
    risk: ["How the detector decides", "Each phone report is checked against a list of warning signs (failed security check, signal too strong, ID requested unscrambled...). Suspicious means something is off. High risk needs at least two different kinds of warning sign, reported by at least two phones. One clue on its own is never treated as proof."],
  };

  function showTerm(btn) {
    const pop = $("#termPop");
    if (!pop.hidden && pop.dataset.for === btn.dataset.term) { pop.hidden = true; return; }
    const [title, text] = TERMS[btn.dataset.term];
    pop.innerHTML = `<b>${esc(title)}</b><p>${esc(text)}</p>`;
    pop.dataset.for = btn.dataset.term;
    pop.hidden = false;
    const r = btn.getBoundingClientRect();
    const left = Math.max(8, Math.min(r.left + window.scrollX, window.scrollX + document.documentElement.clientWidth - pop.offsetWidth - 8));
    pop.style.left = `${left}px`;
    pop.style.top = `${r.bottom + window.scrollY + 6}px`;
  }

  // -------------------------------------------------------------------- UI
  function bindUI() {
    $("#playBtn").addEventListener("click", () => {
      S.playing = !S.playing;
      $("#playBtn").textContent = S.playing ? "Pause" : "Play";
      $("#playBtn").setAttribute("aria-pressed", String(S.playing));
    });
    document.querySelectorAll(".seg button").forEach((b) => b.addEventListener("click", () => {
      S.speed = Number(b.dataset.speed);
      document.querySelectorAll(".seg button").forEach((x) => x.classList.toggle("active", x === b));
    }));
    $("#resetBtn").addEventListener("click", restart);
    $("#introBtn").addEventListener("click", openIntro);
    document.querySelectorAll("[data-exp]").forEach((b) => b.addEventListener("click", () => runExperiment(b.dataset.exp)));
    document.addEventListener("click", (e) => {
      const term = e.target.closest(".term");
      if (term) { e.preventDefault(); e.stopPropagation(); showTerm(term); return; }
      if (!e.target.closest("#termPop")) $("#termPop").hidden = true;
    }, true);
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("#termPop").hidden = true; });
    $("#chain").addEventListener("click", (e) => {
      const b = e.target.closest("[data-step]");
      if (!b) return;
      const i = Number(b.dataset.step);
      S.openStep = S.openStep === i ? null : i;
      renderPanels();
    });
    $("#intro").addEventListener("close", () => { try { localStorage.setItem("rbs-intro-seen", "1"); } catch (_) { /* ignore */ } });
    $("#launchBtn").addEventListener("click", () => (S.fake ? removeFake() : launchFake()));
    $("#powerRange").addEventListener("input", () => {
      const b = Number($("#powerRange").value);
      $("#powerLbl").textContent = powerWord(b);
      if (S.fake) S.fake.boost = b;
    });
    for (const [id, on, off] of [
      ["#defSuci", "SUCI concealment switched on: phones now hide their permanent ID.", "SUCI concealment switched off: phones will reveal their ID if asked."],
      ["#def2g", "2G/3G fallback blocked.", "2G/3G fallback allowed: phones can be pushed to old networks."],
      ["#defDetect", "Fake cell detection switched on.", "Fake cell detection switched off."],
    ]) $(id).addEventListener("change", (e) => log(e.target.checked ? "defense" : "info", e.target.checked ? on : off));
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
    let dragging = false;
    svg.addEventListener("pointerdown", (ev) => {
      const phoneEl = ev.target.closest("[data-phone]");
      if (phoneEl) { S.selected = S.phones.find((p) => p.id === phoneEl.dataset.phone); S.userPicked = true; renderPhones(); return; }
      if (S.fake && ev.target.closest("[data-fake]")) { dragging = true; svg.setPointerCapture(ev.pointerId); ev.preventDefault(); }
    });
    svg.addEventListener("pointermove", (ev) => {
      if (dragging && S.fake) { Object.assign(S.fake, toKm(ev)); hideTip(); return; }
      showTip(ev);
    });
    svg.addEventListener("pointerleave", hideTip);
    window.addEventListener("resize", () => { hideTip(); $("#termPop").hidden = true; });
    const stop = () => { if (dragging) { dragging = false; log("info", `The fake base station was moved${S.fake && S.fake.clone ? `; it still claims to be ${S.fake.clone.short}` : ""}.`); } };
    svg.addEventListener("pointerup", stop);
    svg.addEventListener("pointercancel", stop);
  }

  init().catch((e) => { $("#log").innerHTML = `<li><span></span><i class="k-attack"></i><span>Could not start the simulation: ${esc(e.message)}</span></li>`; });
})();
