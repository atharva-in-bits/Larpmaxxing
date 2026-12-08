/* 5G Rogue Base Station Detection - dashboard logic (vanilla JS + Chart.js) */
(() => {
  "use strict";

  const state = { scenarios: [], runId: null, runs: [], charts: {}, data: {}, config: null };
  const $ = (s) => document.querySelector(s);
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  const pct = (v) => (v === null || v === undefined ? "n/a" : (v * 100).toFixed(1) + "%");
  const hex = (n) => "0x" + Number(n).toString(16).toUpperCase();

  async function api(path, opts = {}) {
    const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.error || res.statusText);
    return body;
  }

  function toast(msg) {
    const t = $("#toast");
    t.textContent = msg;
    t.classList.toggle("show", !!msg);
  }

  const CLASS_META = {
    "Normal": { cls: "normal", ic: "✓", color: () => css("--good") },
    "Suspicious": { cls: "suspicious", ic: "!", color: () => css("--warning") },
    "High Risk": { cls: "high", ic: "✕", color: () => css("--critical") },
    "Not observed": { cls: "none", ic: "–", color: () => css("--muted-mark") },
  };
  const badge = (c) => {
    const m = CLASS_META[c] || CLASS_META["Not observed"];
    return `<span class="badge ${m.cls}"><span class="ic" aria-hidden="true">${m.ic}</span>${esc(c)}</span>`;
  };
  const truthTag = (label) => `<span class="tag truth-${label}">${label ? "rogue" : "legitimate"}</span>`;

  // ------------------------------------------------------------- chart base
  function applyChartDefaults() {
    Chart.defaults.font.family = '"Segoe UI", system-ui, sans-serif';
    Chart.defaults.font.size = 12;
    Chart.defaults.color = css("--text-secondary");
    Chart.defaults.borderColor = css("--grid");
    Chart.defaults.plugins.legend.labels.boxWidth = 10;
    Chart.defaults.plugins.legend.labels.boxHeight = 10;
    Chart.defaults.plugins.legend.labels.color = css("--text-primary");
    Chart.defaults.plugins.tooltip.backgroundColor = css("--surface-2");
    Chart.defaults.plugins.tooltip.titleColor = css("--text-primary");
    Chart.defaults.plugins.tooltip.bodyColor = css("--text-primary");
    Chart.defaults.plugins.tooltip.borderColor = css("--border");
    Chart.defaults.plugins.tooltip.borderWidth = 1;
    Chart.defaults.maintainAspectRatio = false;
    Chart.defaults.animation.duration = 250;
  }

  function mkChart(id, cfg) {
    if (state.charts[id]) state.charts[id].destroy();
    state.charts[id] = new Chart(document.getElementById(id), cfg);
  }

  const barStyle = { borderRadius: 4, borderSkipped: "start", maxBarThickness: 36, borderWidth: 0 };

  // dashed vertical threshold lines on the histogram
  const thresholdPlugin = {
    id: "thresholds",
    afterDatasetsDraw(chart, _args, opts) {
      if (!opts || !opts.lines) return;
      const { ctx, chartArea, scales } = chart;
      const x = scales.x;
      const p0 = x.getPixelForValue(0), p1 = x.getPixelForValue(1);
      ctx.save();
      opts.lines.forEach((l) => {
        const px = p0 + (l.value / 10 - 0.5) * (p1 - p0);
        ctx.strokeStyle = l.color; ctx.lineWidth = 1.5; ctx.setLineDash([5, 4]);
        ctx.beginPath(); ctx.moveTo(px, chartArea.top); ctx.lineTo(px, chartArea.bottom); ctx.stroke();
        ctx.setLineDash([]); ctx.fillStyle = css("--text-primary"); ctx.font = "11px Segoe UI";
        ctx.fillText(l.label, px + 4, chartArea.top + 12);
      });
      ctx.restore();
    },
  };

  // ------------------------------------------------------------------ init
  async function init() {
    try {
      const saved = localStorage.getItem("rbs-theme");
      if (saved) document.documentElement.dataset.theme = saved;
    } catch (_) { /* storage unavailable */ }
    const params = new URLSearchParams(location.search);
    if (["light", "dark"].includes(params.get("theme"))) document.documentElement.dataset.theme = params.get("theme");
    if (params.get("run")) state.runId = Number(params.get("run"));
    applyChartDefaults();
    bindUI();
    state.scenarios = await api("/api/scenarios");
    $("#scenarioSel").innerHTML = state.scenarios.map((s) => `<option value="${s.key}">${esc(s.name)}</option>`).join("");
    showScenarioDesc();
    await loadConfig();
    await loadRuns();
    const hash = location.hash.replace("#", "");
    if (hash) activateTab(hash);
    await refresh();
  }

  function bindUI() {
    document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => {
      activateTab(b.dataset.tab);
      history.replaceState(null, "", "#" + b.dataset.tab);
    }));
    $("#scenarioSel").addEventListener("change", showScenarioDesc);
    $("#runBtn").addEventListener("click", runScenario);
    $("#runAllBtn").addEventListener("click", runAll);
    $("#resetBtn").addEventListener("click", resetHistory);
    $("#runSel").addEventListener("change", async (e) => { state.runId = Number(e.target.value); await refresh(); });
    $("#obsFilter").addEventListener("change", loadObservations);
    $("#themeBtn").addEventListener("click", toggleTheme);
    $("#cfgForm").addEventListener("submit", saveConfig);
    $("#cfgReset").addEventListener("click", resetConfig);
    $("#drawerClose").addEventListener("click", () => ($("#drawer").hidden = true));
    $("#drawer").addEventListener("click", (e) => { if (e.target.id === "drawer") $("#drawer").hidden = true; });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("#drawer").hidden = true; });
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", rerenderCharts);
  }

  function activateTab(name) {
    if (!document.getElementById("tab-" + name)) return;
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
    document.querySelectorAll(".tabpane").forEach((p) => p.classList.toggle("active", p.id === "tab-" + name));
    Object.values(state.charts).forEach((c) => c.resize());
  }

  function toggleTheme() {
    const root = document.documentElement;
    const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme = dark ? "light" : "dark";
    try { localStorage.setItem("rbs-theme", root.dataset.theme); } catch (_) { /* ignore */ }
    rerenderCharts();
  }

  function rerenderCharts() {
    applyChartDefaults();
    if (state.data.charts) renderCharts(state.data.charts);
    if (state.data.evaluation) renderEvaluation(state.data.evaluation);
  }

  function showScenarioDesc() {
    const s = state.scenarios.find((x) => x.key === $("#scenarioSel").value);
    if (s) $("#scenarioDesc").innerHTML = `${esc(s.description)} <strong>Expected:</strong> ${esc(s.expected)} <span class="hint">(${s.ues} UEs × ${s.steps} steps, default seed ${s.default_seed})</span>`;
  }

  async function withBusy(btn, fn) {
    const all = [$("#runBtn"), $("#runAllBtn"), $("#resetBtn")];
    all.forEach((b) => (b.disabled = true));
    const old = btn.textContent; btn.textContent = "Working…";
    try { await fn(); } catch (e) { toast("Error: " + e.message); }
    finally { all.forEach((b) => (b.disabled = false)); btn.textContent = old; }
  }

  function runScenario() {
    return withBusy($("#runBtn"), async () => {
      const key = $("#scenarioSel").value;
      const seed = $("#seedInput").value;
      const t0 = performance.now();
      const run = await api(`/api/scenarios/${key}/run`, { method: "POST", body: JSON.stringify({ seed: seed === "" ? null : Number(seed) }) });
      state.runId = run.id;
      await loadRuns();
      await refresh();
      toast(`Run #${run.id} complete: ${run.n_observations} observations analysed in ${run.detection_ms.toFixed(1)} ms (round trip ${(performance.now() - t0).toFixed(0)} ms).`);
    });
  }

  function runAll() {
    return withBusy($("#runAllBtn"), async () => {
      const r = await api("/api/run-all", { method: "POST" });
      state.runId = Math.max(...Object.values(r.runs));
      await loadRuns();
      await refresh();
      toast(`Executed ${Object.keys(r.runs).length} scenarios.`);
    });
  }

  function resetHistory() {
    if (!confirm("Delete all stored runs, observations, detections and alerts?")) return;
    return withBusy($("#resetBtn"), async () => {
      await api("/api/reset", { method: "POST" });
      state.runId = null;
      await loadRuns();
      await refresh();
      toast("History cleared. Run a scenario to generate new data.");
    });
  }

  async function loadRuns() {
    state.runs = await api("/api/runs");
    if (!state.runId && state.runs.length) state.runId = state.runs[0].id;
    $("#runSel").innerHTML = state.runs.length
      ? state.runs.map((r) => `<option value="${r.id}" ${r.id === state.runId ? "selected" : ""}>#${r.id} · ${esc(r.scenario_name)}</option>`).join("")
      : `<option>No runs yet</option>`;
    renderHistory();
  }

  async function refresh() {
    const q = state.runId ? `?run_id=${state.runId}` : "";
    const [summary, charts, alerts, stations, evaluation] = await Promise.all([
      api("/api/summary" + q), api("/api/charts" + q), api("/api/alerts" + q), api("/api/stations" + q), api("/api/evaluation"),
    ]);
    Object.assign(state.data, { summary, charts, alerts, stations, evaluation });
    renderKpis(summary);
    if (summary.run) {
      $("#scenarioSel").value = summary.run.scenario_key;
      showScenarioDesc();
      renderCharts(charts);
      renderRunPerf(summary.run);
    }
    renderAlerts(alerts);
    renderStations(stations);
    renderEvaluation(evaluation);
    renderHistory();
    await loadObservations();
    $("#csvLink").href = state.runId ? `/api/runs/${state.runId}/export.csv` : "#";
  }

  // ------------------------------------------------------------------ KPIs
  function renderKpis(s) {
    if (!s.run) {
      $("#kpis").innerHTML = `<div class="kpi" style="grid-column:1/-1"><div class="empty">No detection runs stored. Choose a scenario and press <b>Run scenario</b>.</div></div>`;
      return;
    }
    const k = (label, value, foot, dot) => `<div class="kpi"><div class="label">${dot ? `<span class="dot" style="background:${dot}"></span>` : ""}${label}</div><div class="value">${value}</div><div class="foot">${foot}</div></div>`;
    const t = s.run.metrics ? s.run.metrics.timing : {};
    $("#kpis").innerHTML = [
      k("Simulated base stations", s.total_base_stations, `${s.stations_by_kind.legitimate || 0} legitimate · ${s.stations_by_kind.rogue || 0} rogue (sim label)`),
      k("Authorized cells", `${s.authorized_cells_observed}<span class="hint" style="font-size:15px"> / ${s.authorized_cells_registry}</span>`, "observed & matching registry / registry size", css("--series-1")),
      k("Suspicious cells", s.suspicious_cells, "cell-level alerts", css("--warning")),
      k("High-risk alerts", s.high_risk_alerts, "multi-indicator corroborated", css("--critical")),
      k("Mean anomaly score", s.avg_anomaly_score, `max ${s.max_anomaly_score} of 100`),
      k("Observations analysed", s.observations.toLocaleString(), `${t.mean_us_per_observation ?? "–"} µs / observation`),
    ].join("");
    $("#alertCount").textContent = s.suspicious_cells + s.high_risk_alerts;
  }

  // ---------------------------------------------------------------- charts
  function renderCharts(c) {
    if (!c || !c.classification_counts) return;
    const levels = ["Normal", "Suspicious", "High Risk"];
    const statusColors = levels.map((l) => CLASS_META[l].color());

    // network map
    const groups = { "Normal": [], "Suspicious": [], "High Risk": [], "Not observed": [] };
    c.map.stations.forEach((s) => groups[s.verdict].push({ x: s.x_km, y: s.y_km, s }));
    const surface = css("--surface-1");
    const mapSets = [
      { label: "UEs (last step)", data: c.map.ues.map((u) => ({ x: u.x, y: u.y, u })), backgroundColor: css("--muted-mark"), pointRadius: 2.5, pointHoverRadius: 5, pointHitRadius: 6, borderWidth: 0 },
      ...Object.entries(groups).filter(([, v]) => v.length).map(([k, v]) => ({
        label: `Cell – ${k}`, data: v, backgroundColor: CLASS_META[k].color(), borderColor: surface, borderWidth: 2,
        pointStyle: k === "Normal" ? "triangle" : k === "Not observed" ? "circle" : "rectRot",
        pointRadius: k === "Normal" ? 8 : 10, pointHoverRadius: 12, pointHitRadius: 12,
      })),
    ];
    mkChart("mapChart", {
      type: "scatter",
      data: { datasets: mapSets },
      options: {
        scales: {
          x: { min: 0, max: c.map.area_km[0], title: { display: true, text: "x (km)" }, grid: { color: css("--grid") } },
          y: { min: 0, max: c.map.area_km[1], title: { display: true, text: "y (km)" }, grid: { color: css("--grid") } },
        },
        plugins: {
          legend: { position: "bottom", labels: { usePointStyle: true } },
          tooltip: {
            callbacks: {
              label: (ctx) => {
                const d = ctx.raw;
                if (d.u) return `${d.u.id} (${d.x.toFixed(2)}, ${d.y.toFixed(2)})`;
                const s = d.s;
                return [`${s.name}`, `PLMN ${s.plmn} · NCI ${hex(s.nci)} · PCI ${s.pci}`, `Verdict: ${s.verdict}`, `Sim label: ${s.kind}`];
              },
            },
          },
        },
      },
    });

    // classification
    mkChart("classChart", {
      type: "bar",
      data: { labels: levels, datasets: [{ label: "Observations", data: levels.map((l) => c.classification_counts[l]), backgroundColor: statusColors, ...barStyle }] },
      options: { indexAxis: "y", plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true, grid: { color: css("--grid") } }, y: { grid: { display: false } } } },
    });
    const ev = c.event_counts;
    $("#eventStats").innerHTML = levels.map((l) => `<span>${badge(l)} <b>${c.classification_counts[l]}</b></span>`).join("") +
      `<span>events: <b>${ev.attach || 0}</b> attach · <b>${ev.camp || 0}</b> camp · <b>${ev.measurement || 0}</b> measurement</span>`;

    // score histogram, coloured by the zone each bin falls in
    const th = c.thresholds;
    const binColor = (i) => { const mid = i * 10 + 5; return mid >= th.high_risk ? css("--critical") : mid >= th.suspicious ? css("--warning") : css("--good"); };
    mkChart("histChart", {
      type: "bar",
      data: { labels: c.score_histogram.labels, datasets: [{ label: "Observations", data: c.score_histogram.counts, backgroundColor: c.score_histogram.counts.map((_, i) => binColor(i)), ...barStyle, maxBarThickness: 40 }] },
      options: {
        plugins: {
          legend: { display: false },
          thresholds: { lines: [{ value: th.suspicious, label: `suspicious ≥ ${th.suspicious}`, color: css("--warning") }, { value: th.high_risk, label: `high ≥ ${th.high_risk}`, color: css("--critical") }] },
        },
        scales: {
          y: { type: "logarithmic", min: 0.7, title: { display: true, text: "count (log)" }, grid: { color: css("--grid") },
               ticks: { callback: (v) => ([1, 10, 100, 1000, 10000].includes(v) ? v.toLocaleString() : null) } },
          x: { title: { display: true, text: "anomaly score" }, grid: { display: false } },
        },
      },
      plugins: [thresholdPlugin],
    });

    // categories
    const cats = Object.entries(c.category_counts);
    mkChart("catChart", {
      type: "bar",
      data: { labels: cats.map((x) => x[0]), datasets: [{ label: "Indicators fired", data: cats.map((x) => x[1]), backgroundColor: css("--series-1"), ...barStyle }] },
      options: { indexAxis: "y", plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true, grid: { color: css("--grid") } }, y: { grid: { display: false } } } },
    });

    // timeline
    mkChart("timeChart", {
      type: "line",
      data: {
        labels: c.timeline.map((t) => t.step),
        datasets: [
          { label: "Max score", data: c.timeline.map((t) => t.max), borderColor: css("--series-2"), backgroundColor: css("--series-2"), borderWidth: 2, pointRadius: 0, pointHoverRadius: 5, tension: 0.25, clip: 6 },
          { label: "Mean score", data: c.timeline.map((t) => t.mean), borderColor: css("--series-1"), backgroundColor: css("--series-1"), borderWidth: 2, pointRadius: 0, pointHoverRadius: 5, tension: 0.25, clip: 6 },
        ],
      },
      options: {
        interaction: { mode: "index", intersect: false },
        plugins: { legend: { position: "bottom" } },
        layout: { padding: { top: 6 } },
        scales: { y: { min: 0, max: 100, title: { display: true, text: "anomaly score" }, grid: { color: css("--grid") } }, x: { title: { display: true, text: "simulation step" }, grid: { display: false } } },
      },
    });

    // throughput
    const thr = c.throughput_by_class;
    mkChart("thrChart", {
      type: "bar",
      data: { labels: levels, datasets: [{ label: "Mean DL Mbps", data: levels.map((l) => thr[l].mean), backgroundColor: statusColors, ...barStyle }] },
      options: {
        plugins: { legend: { display: false }, tooltip: { callbacks: { afterLabel: (ctx) => `n = ${thr[levels[ctx.dataIndex]].n} connected sessions` } } },
        scales: { y: { beginAtZero: true, title: { display: true, text: "Mbps" }, grid: { color: css("--grid") } }, x: { grid: { display: false } } },
      },
    });
  }

  function renderRunPerf(run) {
    const m = run.metrics;
    if (!m) return;
    const o = m.observation_level, cl = m.cell_level, t = m.timing;
    $("#perfHint").textContent = `Run #${run.id} · ${run.scenario_name} · seed ${run.seed} · positive = ${m.positive_class === "high_risk" ? "High Risk" : "Suspicious + High Risk"}`;
    const met = (l, v) => `<div class="metric"><div class="m-l">${l}</div><div class="m-v">${v}</div></div>`;
    const cm = `<div class="metric"><div class="m-l">Confusion matrix (observations)</div><div class="cm">
        <div class="h"></div><div class="h">pred rogue</div><div class="h">pred legit</div>
        <div class="h">rogue</div><div class="ok" title="true positives">TP ${o.tp}</div><div class="bad" title="false negatives">FN ${o.fn}</div>
        <div class="h">legit</div><div class="bad" title="false positives">FP ${o.fp}</div><div class="ok" title="true negatives">TN ${o.tn}</div></div></div>`;
    $("#runPerf").innerHTML = [
      met("Detection rate (recall)", pct(o.detection_rate)), met("False-positive rate", pct(o.false_positive_rate)),
      met("Accuracy", pct(o.accuracy)), met("Precision", pct(o.precision)),
      met("Cell-level TP / FP / FN", `${cl.tp} / ${cl.fp} / ${cl.fn}`), met("Detection time (total)", `${t.total_ms.toFixed(2)} ms`),
      met("Throughput", `${Math.round(t.observations_per_second).toLocaleString()} obs/s`), cm,
    ].join("");
  }

  // ---------------------------------------------------------------- tables
  function indicatorList(inds, withCount) {
    if (!inds.length) return `<span class="hint">none</span>`;
    return `<ul class="ind-list">${inds.map((i) => `<li><b>${esc(i.rule)}</b> <span class="w">(+${i.weight}${withCount ? `, ×${i.count}` : ""})</span> — ${esc(i.detail)}</li>`).join("")}</ul>`;
  }

  function renderAlerts(alerts) {
    const t = $("#alertsTable");
    if (!alerts.length) { t.innerHTML = `<tr><td class="empty">No alerts for this run.</td></tr>`; return; }
    t.innerHTML = `<thead><tr><th>Severity</th><th class="num">Score</th><th>Cell (PLMN / NCI / PCI / TAC)</th><th class="num">UEs</th><th class="num">Obs</th><th>Steps</th><th>Indicators (rule, weight, occurrences)</th><th>Sim label</th><th></th></tr></thead><tbody>` +
      alerts.map((a) => `<tr><td>${badge(a.severity)}</td><td class="num">${a.score}</td>
        <td class="mono">${esc(a.plmn)} / ${hex(a.nci)} / ${a.pci} / ${hex(a.tac)}</td><td class="num">${a.ue_count}</td><td class="num">${a.obs_count}</td>
        <td>${a.first_step}–${a.last_step}</td><td>${indicatorList(a.indicators, true)}</td><td>${truthTag(a.label)}</td>
        <td><button class="btn sm ${a.acknowledged ? "" : "ghost"}" data-ack="${a.id}">${a.acknowledged ? "Acknowledged" : "Acknowledge"}</button></td></tr>`).join("") + "</tbody>";
    t.querySelectorAll("[data-ack]").forEach((b) => b.addEventListener("click", async () => {
      await api(`/api/alerts/${b.dataset.ack}/ack`, { method: "POST" });
      renderAlerts(await api("/api/alerts?run_id=" + state.runId));
    }));
  }

  function renderStations(rows) {
    const t = $("#stationsTable");
    if (!rows.length) { t.innerHTML = `<tr><td class="empty">No run selected.</td></tr>`; return; }
    t.innerHTML = `<thead><tr><th>Name</th><th>PLMN</th><th>NCI</th><th class="num">PCI</th><th>TAC</th><th class="num">NR-ARFCN</th><th>Site (km)</th><th class="num">RS power</th><th>Security</th><th class="num">Prio</th><th>Registry</th><th>Detector verdict</th><th>Sim label</th></tr></thead><tbody>` +
      rows.map((s) => `<tr><td>${esc(s.name)}${s.profile && s.profile.title ? `<br><span class="hint">${esc(s.profile.title)}</span>` : ""}${s.profile && s.profile.note ? `<br><span class="hint">${esc(s.profile.note)}</span>` : ""}${s.shares_fingerprint ? `<br><span class="hint">broadcast identity is cloned by a rogue</span>` : ""}</td>
        <td class="mono">${esc(s.plmn)}</td><td class="mono">${hex(s.nci)}</td><td class="num">${s.pci}</td><td class="mono">${hex(s.tac)}</td><td class="num">${s.arfcn}</td>
        <td>${s.x_km.toFixed(1)}, ${s.y_km.toFixed(1)}</td><td class="num">${s.tx_power_dbm} dBm</td><td class="mono">${esc(s.cipher_alg)}/${esc(s.integrity_alg)}</td><td class="num">${s.reselection_priority}</td>
        <td>${s.in_registry ? "registered" : "<b>not registered</b>"}</td><td>${badge(s.verdict)}${s.verdict_score !== null ? ` <span class="hint">${s.verdict_score}</span>` : ""}</td><td>${truthTag(s.label)}</td></tr>`).join("") + "</tbody>";
  }

  async function loadObservations() {
    const t = $("#obsTable");
    if (!state.runId) { t.innerHTML = `<tr><td class="empty">No run selected.</td></tr>`; return; }
    const f = $("#obsFilter").value;
    const rows = await api(`/api/observations?run_id=${state.runId}&limit=200${f ? "&classification=" + encodeURIComponent(f) : ""}`);
    state.data.observations = rows;
    if (!rows.length) { t.innerHTML = `<tr><td class="empty">No observations match.</td></tr>`; return; }
    t.innerHTML = `<thead><tr><th class="num">ID</th><th class="num">Step</th><th>UE</th><th>Event</th><th>PLMN / NCI / PCI</th><th class="num">RSRP</th><th class="num">SINR</th><th>Auth</th><th>Sec</th><th>Identity req</th><th>Reject / redirect</th><th class="num">DL Mbps</th><th class="num">Score</th><th>Class</th><th>Sim label</th></tr></thead><tbody>` +
      rows.map((o, i) => `<tr class="clickable" data-i="${i}"><td class="num">${o.id}</td><td class="num">${o.step}</td><td>${o.ue_id}</td><td>${o.event}</td>
        <td class="mono">${esc(o.plmn)} / ${hex(o.nci)} / ${o.pci}</td><td class="num">${o.rsrp_dbm.toFixed(1)}</td><td class="num">${o.sinr_db.toFixed(1)}</td>
        <td>${esc(o.auth_result)}${o.emergency ? " <span class='tag'>emergency</span>" : ""}</td><td class="mono">${o.cipher_alg ? esc(o.cipher_alg + "/" + o.integrity_alg) : "–"}</td><td>${esc(o.identity_request)}</td>
        <td>${o.reject_cause ? "#" + o.reject_cause : ""}${o.redirect_rat ? " → " + esc(o.redirect_rat) : ""}</td><td class="num">${o.dl_throughput_mbps ?? "–"}</td>
        <td class="num">${o.score}</td><td>${badge(o.classification)}</td><td>${truthTag(o.label)}</td></tr>`).join("") + "</tbody>";
    t.querySelectorAll("tr.clickable").forEach((r) => r.addEventListener("click", () => openObservation(rows[Number(r.dataset.i)])));
  }

  function openObservation(o) {
    const kv = (k, v) => `<dt>${k}</dt><dd>${v}</dd>`;
    $("#drawerBody").innerHTML = `<h2>Observation #${o.id}</h2><p>${badge(o.classification)} &nbsp; score <b>${o.score}</b> / 100 · ${o.indicators.length} indicator(s) · analysed in ${o.exec_us.toFixed(1)} µs</p>
      <h3 style="font-size:13px">Indicators</h3>${indicatorList(o.indicators, false)}
      <dl class="kv">${kv("UE", `${o.ue_id} at (${o.ue_x_km}, ${o.ue_y_km}) km`)}${kv("Event / step", `${o.event} / ${o.step}`)}
      ${kv("PLMN", o.plmn)}${kv("NCI / PCI / TAC", `${hex(o.nci)} / ${o.pci} / ${hex(o.tac)}`)}${kv("NR-ARFCN", o.arfcn)}
      ${kv("RSRP / RSRQ / SINR", `${o.rsrp_dbm} dBm / ${o.rsrq_db} dB / ${o.sinr_db} dB`)}${kv("Reselection priority", o.reselection_priority)}
      ${kv("Authentication", o.auth_result)}${kv("Cipher / integrity", `${o.cipher_alg ?? "–"} / ${o.integrity_alg ?? "–"}`)}
      ${kv("Identity request", o.identity_request)}${kv("Reject cause", o.reject_cause ?? "–")}${kv("Redirect", o.redirect_rat ?? "–")}
      ${kv("Emergency session", o.emergency ? "yes" : "no")}${kv("DL throughput", o.dl_throughput_mbps !== null ? o.dl_throughput_mbps + " Mbps" : "–")}
      ${kv("Latency", o.latency_ms !== null ? o.latency_ms + " ms" : "–")}${kv("Sim label (ground truth)", `${truthTag(o.label)} from ${esc(o.source_uid)}`)}</dl>`;
    $("#drawer").hidden = false;
  }

  // ------------------------------------------------------------ evaluation
  function renderEvaluation(ev) {
    const rows = ev.scenarios || [];
    const ov = ev.overall_observation_level;
    const k = (label, value, foot) => `<div class="kpi"><div class="label">${label}</div><div class="value">${value}</div><div class="foot">${foot}</div></div>`;
    const meanUs = rows.length ? (rows.reduce((a, r) => a + r.metrics.timing.mean_us_per_observation, 0) / rows.length).toFixed(1) : "–";
    $("#evalKpis").innerHTML = ov ? [
      k("Detection rate", pct(ov.detection_rate), `TP ${ov.tp} / rogue obs ${ov.tp + ov.fn}`),
      k("False-positive rate", pct(ov.false_positive_rate), `FP ${ov.fp} / legit obs ${ov.fp + ov.tn}`),
      k("Accuracy", pct(ov.accuracy), `${ov.total.toLocaleString()} labelled observations`),
      k("Precision", pct(ov.precision), "TP / (TP + FP)"),
      k("Recall", pct(ov.recall), "TP / (TP + FN)"),
      k("Mean detection time", `${meanUs} µs`, "per observation, mean of scenarios"),
    ].join("") : `<div class="kpi" style="grid-column:1/-1"><div class="empty">Run the scenarios to compute metrics.</div></div>`;

    const short = (n) => n.replace(/^\d+\.\s*/, "");
    const labels = rows.map((r) => short(r.scenario_name));
    const series = [
      ["Detection rate", "detection_rate", "--series-1"], ["Precision", "precision", "--series-2"],
      ["Accuracy", "accuracy", "--series-3"],
    ];
    mkChart("fprChart", {
      type: "bar",
      data: { labels, datasets: [{ label: "False-positive rate", data: rows.map((r) => r.metrics.observation_level.false_positive_rate * 100), backgroundColor: css("--series-1"), ...barStyle }] },
      options: {
        indexAxis: "y",
        plugins: { legend: { display: false }, tooltip: { callbacks: { label: (ctx) => { const o = rows[ctx.dataIndex].metrics.observation_level; return `FPR ${ctx.raw.toFixed(2)}% (FP ${o.fp} of ${o.fp + o.tn})`; } } } },
        scales: { x: { beginAtZero: true, suggestedMax: 2, title: { display: true, text: "%" }, grid: { color: css("--grid") } }, y: { grid: { display: false } } },
      },
    });
    mkChart("evalChart", {
      type: "bar",
      data: { labels, datasets: series.map(([l, key, col]) => ({ label: l, data: rows.map((r) => r.metrics.observation_level[key] === null ? null : r.metrics.observation_level[key] * 100), backgroundColor: css(col), ...barStyle, maxBarThickness: 18, borderColor: css("--surface-1"), borderWidth: 0 })) },
      options: {
        plugins: { legend: { position: "bottom" }, tooltip: { callbacks: { label: (ctx) => `${ctx.dataset.label}: ${ctx.raw === null ? "n/a (no rogue in scenario)" : ctx.raw.toFixed(1) + "%"}` } } },
        scales: { y: { min: 0, max: 100, title: { display: true, text: "%" }, grid: { color: css("--grid") } }, x: { grid: { display: false }, ticks: { autoSkip: false, maxRotation: 30 } } },
      },
    });
    mkChart("timeEvalChart", {
      type: "bar",
      data: { labels, datasets: [{ label: "µs / observation", data: rows.map((r) => r.metrics.timing.mean_us_per_observation), backgroundColor: css("--series-1"), ...barStyle }] },
      options: { indexAxis: "y", plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true, title: { display: true, text: "µs" }, grid: { color: css("--grid") } }, y: { grid: { display: false } } } },
    });

    $("#evalTable").innerHTML = rows.length ? `<thead><tr><th>Scenario</th><th class="num">Run</th><th class="num">Obs</th><th class="num">TP</th><th class="num">FP</th><th class="num">TN</th><th class="num">FN</th><th class="num">Detection rate</th><th class="num">FPR</th><th class="num">Accuracy</th><th class="num">Precision</th><th class="num">Recall</th><th class="num">F1</th><th class="num">Cells TP/FP/FN</th><th class="num">µs/obs</th><th class="num">Total ms</th></tr></thead><tbody>` +
      rows.map((r) => { const o = r.metrics.observation_level, c = r.metrics.cell_level, t = r.metrics.timing;
        return `<tr><td>${esc(r.scenario_name)}</td><td class="num">#${r.id}</td><td class="num">${o.total}</td><td class="num">${o.tp}</td><td class="num">${o.fp}</td><td class="num">${o.tn}</td><td class="num">${o.fn}</td>
        <td class="num">${pct(o.detection_rate)}</td><td class="num">${pct(o.false_positive_rate)}</td><td class="num">${pct(o.accuracy)}</td><td class="num">${pct(o.precision)}</td><td class="num">${pct(o.recall)}</td><td class="num">${o.f1 ?? "n/a"}</td>
        <td class="num">${c.tp}/${c.fp}/${c.fn}</td><td class="num">${t.mean_us_per_observation}</td><td class="num">${t.total_ms.toFixed(2)}</td></tr>`; }).join("") +
      (ov ? `<tr><td><b>All scenarios (pooled)</b></td><td></td><td class="num"><b>${ov.total}</b></td><td class="num">${ov.tp}</td><td class="num">${ov.fp}</td><td class="num">${ov.tn}</td><td class="num">${ov.fn}</td><td class="num"><b>${pct(ov.detection_rate)}</b></td><td class="num"><b>${pct(ov.false_positive_rate)}</b></td><td class="num"><b>${pct(ov.accuracy)}</b></td><td class="num"><b>${pct(ov.precision)}</b></td><td class="num"><b>${pct(ov.recall)}</b></td><td class="num">${ov.f1 ?? "n/a"}</td><td></td><td></td><td></td></tr>` : "") + "</tbody>"
      : `<tr><td class="empty">No runs yet.</td></tr>`;
  }

  function renderHistory() {
    const t = $("#historyTable");
    if (!state.runs.length) { t.innerHTML = `<tr><td class="empty">No runs yet.</td></tr>`; return; }
    t.innerHTML = `<thead><tr><th class="num">Run</th><th>Scenario</th><th>Started (UTC)</th><th class="num">Seed</th><th class="num">Stations</th><th class="num">UEs</th><th class="num">Observations</th><th class="num">Suspicious</th><th class="num">High Risk</th><th class="num">Detection rate</th><th class="num">FPR</th><th class="num">Detection ms</th></tr></thead><tbody>` +
      state.runs.map((r) => { const o = r.metrics ? r.metrics.observation_level : {};
        return `<tr class="clickable ${r.id === state.runId ? "current" : ""}" data-id="${r.id}"><td class="num">#${r.id}</td><td>${esc(r.scenario_name)}</td><td>${esc(r.started_at.replace("T", " ").replace("+00:00", ""))}</td><td class="num">${r.seed}</td>
        <td class="num">${r.n_stations}</td><td class="num">${r.n_ues}</td><td class="num">${r.n_observations}</td><td class="num">${r.alert_counts.Suspicious}</td><td class="num">${r.alert_counts["High Risk"]}</td>
        <td class="num">${pct(o.detection_rate)}</td><td class="num">${pct(o.false_positive_rate)}</td><td class="num">${r.detection_ms.toFixed(2)}</td></tr>`; }).join("") + "</tbody>";
    t.querySelectorAll("tr.clickable").forEach((r) => r.addEventListener("click", async () => {
      state.runId = Number(r.dataset.id);
      $("#runSel").value = state.runId;
      await refresh();
      activateTab("overview");
    }));
  }

  // ---------------------------------------------------------------- config
  const TH_HELP = {
    suspicious: "Score at/above which an observation is Suspicious",
    high_risk: "Score at/above which an observation may be High Risk",
    min_categories_high_risk: "Independent indicator categories required for High Risk",
    min_ue_corroboration: "Distinct UEs needed for a full-strength cell alert",
  };
  const PARAM_HELP = {
    rsrp_margin_db: "dB above propagation model treated as anomalous",
    location_tolerance: "Extra fraction of registered cell radius tolerated",
    max_network_priority: "Highest reselection priority the operator uses",
  };

  async function loadConfig() {
    const cfg = await api("/api/config");
    state.config = cfg;
    const field = (group, k, v, help, step) => `<label class="field"><span>${esc(k)}${help ? `<small>${esc(help)}</small>` : ""}</span><input type="number" step="${step}" name="${group}.${k}" value="${v}"></label>`;
    $("#cfgThresholds").innerHTML = Object.entries(cfg.thresholds).map(([k, v]) => field("thresholds", k, v, TH_HELP[k], k.startsWith("min_") ? 1 : "any")).join("");
    $("#cfgParams").innerHTML = Object.entries(cfg.params).map(([k, v]) => field("params", k, v, PARAM_HELP[k], "any")).join("");
    $("#cfgWeights").innerHTML = Object.entries(cfg.weights).map(([k, v]) => field("weights", k, v, "", "any")).join("");
    $("#cfgForm").positive_class.value = cfg.positive_class;
  }

  async function saveConfig(e) {
    e.preventDefault();
    const body = { thresholds: {}, params: {}, weights: {}, positive_class: e.target.positive_class.value };
    e.target.querySelectorAll("input[name]").forEach((i) => { const [g, k] = i.name.split("."); body[g][k] = Number(i.value); });
    try {
      const r = await api("/api/config", { method: "PUT", body: JSON.stringify(body) });
      $("#cfgMsg").textContent = `Saved. Re-evaluated ${r.re_evaluated_runs.length} stored run(s).`;
      await loadConfig(); await loadRuns(); await refresh();
    } catch (err) { $("#cfgMsg").textContent = "Error: " + err.message; }
  }

  async function resetConfig() {
    const r = await api("/api/config", { method: "PUT", body: JSON.stringify({ reset: true }) });
    $("#cfgMsg").textContent = `Defaults restored. Re-evaluated ${r.re_evaluated_runs.length} run(s).`;
    await loadConfig(); await loadRuns(); await refresh();
  }

  init().catch((e) => toast("Failed to load dashboard: " + e.message));
})();
