# 5G Rogue Base Station Detection and Threat Analysis System

A software-only educational simulation of the **5G rogue (false) base station** threat. The system:
- simulates legitimate gNBs, unauthorized gNBs and mobile users (UEs),
- produces labelled network observations,
- runs a rule-based anomaly detector over them,
- classifies the results as **Normal / Suspicious / High Risk**,
- shows everything on a Flask + Chart.js security dashboard backed by SQLite.

> **Defensive simulation only.** Nothing in this project transmits radio signals or touches real devices, networks or subscriber data. The "rogue" stations are database records with protocol *outcomes* attached; they exist only to produce labelled test data.
> **Every number produced here is SIMULATED.** The dashboard, the CSV exports and the reports all say so. They describe how the detector behaves on this simulation model, not how it would perform on a real network.

![Overview](docs/screenshots/01_overview_mixed.png)

---

## 1. Threat model

The project follows the *Rogue Base Station* entry of the CafeTele 5G threat model (<https://www.cafetele.com/labs/5g-security/threat-model/#rogue>). That page renders client-side, and its text could not be retrieved automatically. The threat behaviours below therefore follow the standard 5G false-base-station model in 3GPP **TS 33.501** (5G security architecture) and **TR 33.809** (study on false base station detection), which that page is based on.

| Attacker capability (what a rogue gNB does) | Observable symptom used by the detector |
|---|---|
| Broadcasts a cell identity that is not part of the operator's deployment | NCI not in the authorized registry (R2) |
| Broadcasts a PLMN that should not be present | PLMN not home or roaming partner (R1) |
| Clones a real cell's identity somewhere else | Location inconsistency (R3), RSRP above propagation model (R4) |
| Has no subscriber key K, so it cannot run 5G-AKA correctly | UE sees an AUTN MAC failure (R5) |
| Skips authentication and sends a Security Mode Command | Authentication bypass attempt (R5) |
| Negotiates null security (NEA0 / NIA0) | Security configuration violation (R6) |
| Requests the identity with the null protection scheme (SUPI in clear) | Identity-privacy violation (R7) |
| Redirects UEs to GSM/UMTS (downgrade) | Redirect to legacy RAT (R8) |
| Sends registration reject with "permanent" causes (#3/#6/#7) for DoS | Reject-cause abuse (R9) |
| Uses high power or priority to attract UEs | Reselection priority above network maximum (R10), R4 |

---

## 2. Quick start

Requirements: Python 3.10 or later (tested with 3.13.9 on Windows 11). The dashboard needs a modern browser. The optional browser test and screenshot scripts need Node 20+ and Microsoft Edge or Chrome.

```bash
# 1. create and activate a virtual environment
python -m venv .venv
.venv\Scripts\activate            # Windows
# source .venv/bin/activate       # Linux / macOS

# 2. install dependencies (Flask, pytest)
pip install -r requirements.txt

# 3. run the application
python app.py
#   -> first start creates database/rbs_detection.db, seeds the authorized registry
#      and runs all 7 test scenarios once
#   -> open http://127.0.0.1:5000

# 4. run the automated tests
python -m pytest -q

# 5. regenerate the evaluation report (also repeats every scenario on 10 extra seeds)
python scripts/run_evaluation.py --seeds 10      # -> reports/evaluation_report.md + .json

# 6. (optional, app must be running) browser end-to-end test and screenshots
node --experimental-websocket scripts/e2e_browser_test.mjs     # Node 20 (Node 22+: omit the flag)
powershell -ExecutionPolicy Bypass -File scripts/screenshots.ps1
```

Chart.js 4.4.1 is bundled in `static/vendor/`, so the dashboard also works offline. If the bundled file is missing, the page loads it from cdnjs instead.

### Live demo on GitHub Pages

**https://atharva-in-bits.github.io/Larpmaxxing/**

GitHub Pages can only serve static files, so the published site runs the unchanged Python backend inside the visitor's browser with [Pyodide](https://pyodide.org) (CPython compiled to WebAssembly). `static/js/pyodide-bridge.js` loads Python, SQLite, Flask and this project's source code. It then answers the dashboard's `/api/...` requests through the Flask test client instead of the network. Consequences:

- The site is always on and costs nothing; there is no server to sleep.
- The first visit downloads about 15 MB (Python runtime) and takes several seconds to start. Later visits load from the browser cache.
- Each visitor gets a private in-memory database, seeded with the 7 scenarios on every page load. Nothing is shared between visitors or kept after a reload.

`.github/workflows/pages.yml` runs the tests, builds the site with `python scripts/build_static.py` and publishes it on every push to `main`. One-time setup: in the repository, open **Settings → Pages** and set **Source** to **GitHub Actions**.

To preview the static build locally:

```bash
python scripts/build_static.py --out _preview/Larpmaxxing
python -m http.server 8077 --directory _preview      # open http://127.0.0.1:8077/Larpmaxxing/
```

### Alternative: deploying the Flask server to Render

The repository also includes `render.yaml` (a Render Blueprint), a `Procfile` and `wsgi.py` (the production entry point, served by gunicorn).

1. Push this repository to GitHub.
2. In Render, choose **New → Blueprint**, select the repository and click **Apply**.
3. When the build finishes, open the `*.onrender.com` URL Render shows you.

On first start the service creates its SQLite database at `/tmp/rbs_detection.db` and runs all 7 scenarios (under a second). The free plan's disk is not persistent, so whenever the service restarts or wakes from sleep, the database is rebuilt and history created through the dashboard is lost. A free service sleeps after 15 minutes without traffic; the first request after that takes about a minute.

The dashboard has no login. Anyone with the URL can run scenarios, change the detection configuration and clear the history. That's acceptable for a classroom demo, but don't use the deployment for anything that needs access control.

---

## 3. Architecture

```mermaid
flowchart LR
  subgraph SIM[Simulation layer - software only]
    L[Legitimate gNB simulator<br/>simulator/legitimate.py]
    R[Rogue gNB simulator<br/>simulator/rogue.py]
    U[UE simulator<br/>simulator/ue.py]
    S[Scenario builder<br/>simulator/scenarios.py]
  end
  REG[(Authorized registry<br/>PLMNs + cells)]
  DB[(SQLite<br/>database/schema.sql)]
  subgraph DET[Detection layer]
    RU[Rules R1-R10<br/>detection/rules.py]
    EN[Engine: scoring +<br/>cell aggregation<br/>detection/engine.py]
    CL[Classifier<br/>detection/classifier.py]
  end
  EV[Evaluation<br/>evaluation/metrics.py]
  API[Flask REST API<br/>app.py]
  UI[Dashboard<br/>HTML/CSS/JS + Chart.js]

  L --> REG
  L & R --> S --> U -->|labelled observations| DB
  DB -->|observations without labels| EN
  REG --> RU --> EN --> CL --> DB
  DB -->|labels + predictions| EV --> DB
  DB <--> API <--> UI
  P[pipeline.py] -. orchestrates .-> S & EN & EV
```

The ground truth (`label`, `source_uid`) is saved with every observation, but `DetectionEngine.analyze()` removes these fields before any rule runs. A unit test (`test_engine_ignores_ground_truth`) checks that flipping them never changes the output. Only the evaluation module and the "Sim label" columns on the dashboard read them.

### Directory layout

```
app.py                      Flask REST API + dashboard route
pipeline.py                 simulate -> store -> detect -> classify -> alert -> evaluate
config.py                   environment constants + default (configurable) detection config
common/radio.py             path-loss / RSRP / spectral-efficiency model
simulator/
  models.py                 BaseStation dataclass, NCI construction
  legitimate.py             Module 1 - legitimate network + authorized registry export
  rogue.py                  Module 2 - rogue profiles (software records only)
  ue.py                     Module 3 - UE mobility, cell discovery, selection, attach outcomes
  scenarios.py              Module 8 - the 7 labelled test scenarios
detection/
  rules.py                  Module 4 - ten indicator rules R1..R10
  engine.py                 Module 4 - scoring, timing, cell-level aggregation
  classifier.py             Module 5 - Normal / Suspicious / High Risk
evaluation/metrics.py       Module 9 - confusion matrix, DR, FPR, accuracy, precision, recall, F1, timing
database/schema.sql, db.py  Module 7 - SQLite schema + access helpers
templates/index.html        Module 6 - dashboard markup
static/css/style.css        dashboard styling (light + dark theme)
static/js/dashboard.js      dashboard logic + Chart.js charts
static/vendor/              Chart.js 4.4.1
tests/                      pytest unit, scenario and API tests (34)
scripts/run_evaluation.py   batch evaluation + multi-seed robustness report
scripts/e2e_browser_test.mjs  headless-browser end-to-end test (12 checks)
scripts/screenshots.ps1     dashboard screenshots (headless Edge)
reports/                    generated evaluation report
docs/screenshots/           dashboard screenshots
```

---

## 4. Modules

### Module 1 – Legitimate base station simulator (`simulator/legitimate.py`)
- **Home network "SimTel".** PLMN **001-01** is the ITU test PLMN, used so that no real operator is imitated. It has a 4 × 3 grid of 12 gNBs, about 3 km apart, in a 12 × 9 km area, on band n78 with two NR-ARFCNs and four tracking areas.
- **Roaming partner "PartnerNet".** PLMN **001-02**, with 2 cells at the edge of the area.
- **Cell identities.** NR Cell Identity = `gNB-ID (22 bit) << 14 | local cell ID`. Each cell has a unique PCI (0–1007), a TAC, an ARFCN, a site position, a reselection priority and an RS power of 24 dBm.
- **Authorized registry.** The same seeded deployment (`NETWORK_SEED = 42`) is exported as the registry the detector trusts: tables `authorized_plmns` and `authorized_cells`.
- **Normal behaviour (`legitimate_attach`).** Ordinary registrations succeed with NEA2/NIA2. Realistic noise is added:
  - SQN resynchronisation (1.5 % by default),
  - EPS fallback to LTE,
  - SUCI identity requests,
  - rare MAC failures (mixed scenario only),
  - unauthenticated emergency sessions, where TS 33.501 allows NEA0/NIA0.

### Module 2 – Rogue base station simulator (`simulator/rogue.py`)
There are eight profiles: `unknown_cell`, `unexpected_plmn`, `auth_failure_clone`, `multi_anomaly`, `clone_remote`, `downgrade_attack`, `dos_reject` and `identity_catcher`. Each profile sets these fields:
- PLMN: spoofed home PLMN or a foreign one,
- identity mode: unknown NCI, co-located clone, or remote clone,
- power boost and reselection priority,
- authentication behaviour: passive, MAC failure, bypass, or reject,
- security algorithms,
- identity request type,
- reject cause,
- redirect RAT.

`rogue_attach()` returns only the *outcome a UE would observe*. Every rogue record has `label = 1`.

### Module 3 – UE simulator (`simulator/ue.py`)
- **Mobility.** N UEs start at random positions and take a random-walk step of 0.05–0.35 km per time step. In the false-positive scenario, half of them stay parked next to antennas.
- **Cell discovery.** Each UE measures RSRP from every station: `RSRP = P_tx − PL(d) + S + f`. Here `PL(d) = 128.1 + 37.6·log10(d_km)`, `S ~ N(0, 6 dB)` is persistent shadowing per UE–station pair, and `f ~ N(0, 1.5 dB)` is fast fading. Cells below −125 dBm are not decodable.
- **SINR and RSRQ.** SINR is computed against thermal noise plus 50 % load interference from the other visible cells. RSRQ is derived from SINR.
- **Cell selection.** The UE ranks candidate cells of its home or equivalent PLMN by `RSRP + 3 dB × reselection priority`. This is why high-priority rogues attract UEs.
- **Events.** Each step a UE generates:
  - an `attach` (registration, 50 %) or `camp` observation for its serving cell,
  - a `measurement` report for its strongest neighbour (60 %), from any PLMN.
- **Connection outcomes.** These come from Module 1 or Module 2. Simulated DL throughput is `100 MHz × min(0.75·log2(1+SINR), 7.4) / UEs on cell`. Rogue cells have no core network, so they give less than 1 Mbps with 80–250 ms latency.

### Module 4 – Detection engine (`detection/rules.py`, `detection/engine.py`)
Ten rules, each in an independent **evidence category**:

| # | Rule id (weight) | Category | Fires when |
|---|---|---|---|
| R1 | `plmn_unauthorized` (35) | plmn | PLMN is neither home nor an authorized roaming partner |
| R2 | `cell_unknown` (30), `cell_plmn_mismatch` (25), `cell_param_mismatch` (20) | cell_identity | NCI not registered; NCI registered under another PLMN; PCI/TAC/ARFCN differ from the registry |
| R3 | `location_inconsistent` (20) | location | UE is farther from the registered site than its max range (4.5 km) |
| R4 | `rsrp_excess` (10) | radio | RSRP is more than 20 dB above the propagation model for the registered site (about 3.3 σ of shadowing) |
| R5 | `auth_mac_failure` (35), `auth_bypass` (30), `auth_sync_failure` (8) | authentication | Network failed to prove knowledge of K; Security Mode Command without authentication; SQN resync (weak, common in legitimate networks) |
| R6 | `null_integrity` (30), `null_cipher` (15) | security_config | NIA0 / NEA0 outside an emergency session |
| R7 | `identity_cleartext` (25) | identity_privacy | Identity requested with the null-scheme SUCI (SUPI in clear) |
| R8 | `redirect_legacy` (20), `redirect_lte` (5) | downgrade | Redirect to GSM/UMTS; LTE redirect (usually legitimate EPS fallback) |
| R9 | `reject_permanent` (25), `reject_temporary` (10) | reject | 5GMM reject #3/#6/#7 (UE may bar its USIM) or #11/#12/#13/#15 |
| R10 | `reselection_priority` (10) | broadcast_config | Broadcast priority above the operator's maximum (5) |

All weights and parameters can be changed from the dashboard (Configuration tab) or with `PUT /api/config`.

### Module 5 – Threat classification (`detection/classifier.py`)
See [§5.2](#52-observation-scoring-and-classification). The thresholds and the corroboration requirements can be configured.

### Module 6 – Security dashboard (`templates/`, `static/`)
The dashboard has seven tabs:
- **Overview:**
  - KPI tiles: total simulated base stations, authorized cells, suspicious cells, high-risk alerts, mean anomaly score, observations and µs/observation,
  - network map (cells coloured by verdict),
  - observation classification,
  - anomaly-score histogram with threshold lines,
  - indicator categories,
  - score over time,
  - throughput by class,
  - detection performance of the current run with a confusion matrix.
- **Alerts:** cell-level alerts with evidence and an acknowledge button.
- **Base stations:** registry status, detector verdict and simulation label.
- **UE observations:** filterable table with a detail drawer and labelled CSV export.
- **Evaluation:** metrics per scenario and pooled, charts for detection performance, FPR and execution time, and the metric definitions.
- **Configuration:** thresholds, weights and parameters; saving re-evaluates every stored run.
- **Detection history:** all runs; click a row to view it.

Light and dark themes are supported. The layout is responsive down to 390 px. Status colours always come with an icon and a text label.

### Module 7 – Database (`database/schema.sql`)
| Table | Content |
|---|---|
| `scenarios` | the test scenario definitions |
| `authorized_plmns`, `authorized_cells` | the trusted registry |
| `runs` | one row per scenario execution, with config snapshot, metrics JSON and detection time |
| `base_stations` | simulated legitimate and rogue stations per run, with ground-truth label |
| `ue_observations` | every UE observation record, with ground-truth label |
| `detection_results` | per-observation score, class, indicators and execution time (µs) |
| `alerts` | cell-level security alerts, severity and acknowledgement |
| `config` | the active detection configuration |

### Module 8 – Test scenarios (`simulator/scenarios.py`)
| # | Scenario | Design | Expected |
|---|---|---|---|
| 1 | Normal legitimate network | 14 authorized cells, ordinary noise | no alerts |
| 2 | Unknown cell identity | home PLMN, unregistered NCI, broadcast only | **Suspicious** (one indicator only, so never High Risk) |
| 3 | Unexpected PLMN | PLMN 001-99; roaming partner 001-02 present as a control | 001-99 Suspicious, 001-02 Normal |
| 4 | Authentication failure | exact co-located clone of a real cell; registrations hit AKA MAC failure | Suspicious; passive measurements indistinguishable |
| 5 | Multiple simultaneous anomalies | unknown NCI, +15 dB, priority 7, auth bypass, NEA0/NIA0, null-scheme identity, GSM redirect | **High Risk** |
| 6 | False-positive test | legitimate only, with unusual but valid events: 15 % SQN resync, 8 % EPS fallback, 5 % emergency NIA0 sessions, SUCI requests, UEs next to antennas, roaming cells, **one cell re-planned to a new PCI while the registry is stale** | no High Risk; ideally Normal |
| 7 | Mixed evaluation set | 50 UEs × 15 steps, 5 different rogue profiles, legitimate MAC-failure noise | headline metrics |

Every scenario has a fixed default seed, so it is reproducible. You can enter any other seed in the dashboard.

### Module 9 – Evaluation (`evaluation/metrics.py`)
See [§5.4](#54-evaluation-metrics).

---

## 5. Algorithms (for academic presentation)

### 5.1 Rule-based indicator extraction
For an observation *o*, each rule *Rᵢ* returns a set of indicators. Each indicator is a tuple `(rule, category, weight wᵢ, explanation)`. The rules are deterministic predicates over *o* and the registry *G*:

```
R1: o.plmn ∉ G.plmns
R2: o.plmn ∈ G.plmns ∧ (o.plmn, o.nci) ∉ G.cells                          -> unknown / PLMN mismatch
    (o.plmn, o.nci) ∈ G.cells ∧ (o.pci, o.tac, o.arfcn) ≠ registered       -> parameter mismatch
R3: dist(o.ue_pos, cell.site) > cell.max_range · (1 + tolerance)
R4: o.rsrp − (cell.P_tx − PL(dist)) > margin_dB
R5: o.auth ∈ {mac_failure, bypass_attempt, sync_failure}
R6: ¬o.emergency ∧ (o.integrity = NIA0 ∨ o.cipher = NEA0)
R7: o.identity_request = null_scheme_suci
R8: o.redirect ∈ {GSM, UMTS, LTE}
R9: o.reject_cause ∈ permanent ∪ temporary causes
R10: o.priority > max_network_priority
```

Each rule is O(1): the registry lookups are hash-map look-ups. A whole observation costs O(#rules), which measures about 10 µs in Python.

### 5.2 Observation scoring and classification
```
score(o)      = min(100, Σ wᵢ over fired indicators)
categories(o) = number of distinct evidence categories among fired indicators

class(o) = High Risk    if score ≥ T_high  AND  categories ≥ K_cat     (default 60, 2)
           Suspicious   if score ≥ T_susp                               (default 25)
           Normal       otherwise
```
**Why the category condition?** The requirement says no single indicator is definitive proof. A single rule can never produce *High Risk*, even if its weight is raised to 100 (test `test_no_single_indicator_is_high_risk`). Two indicators from the same category, such as NEA0 and NIA0, also count as one. High Risk needs independent kinds of evidence that agree, for example *unknown identity* together with *authentication failure*.

The weights are set so that weak, commonly benign signals stay below the Suspicious threshold even when they occur together. SQN resync (8) + LTE fallback (5) + RSRP excess (10) = 23 < 25.

### 5.3 Cell-level aggregation with UE corroboration
Observations are grouped by broadcast fingerprint `(PLMN, NCI, PCI, TAC, ARFCN)`. For each cell *c*:
```
m_u        = max score over observations of UE u            (per-UE evidence)
ranked     = m_u sorted in descending order, n = #UEs
cell_score = ranked[k-1]               if n ≥ k             (k = min_ue_corroboration, default 2)
           = ranked[0] · n / k         otherwise            (an uncorroborated report is down-weighted)
cell_cats  = categories reported by at least min(k, n) distinct UEs
class(c)   = classify(cell_score, cell_cats)  -> alert if not Normal
```
Taking the k-th highest per-UE maximum, rather than the overall maximum, means one malfunctioning or malicious UE cannot raise an alert on its own.

### 5.4 Evaluation metrics
The positive class is "transmitted by a rogue station" (simulator label 1). A prediction is positive when its class is Suspicious or High Risk. This can be switched to *High Risk only*.
```
Detection rate = Recall = TP / (TP + FN)
False-positive rate     = FP / (FP + TN)
Accuracy                = (TP + TN) / (TP + FP + TN + FN)
Precision               = TP / (TP + FP)
F1                      = 2 · Precision · Recall / (Precision + Recall)
```
Metrics that are undefined (for example, recall when a scenario has no rogue) are reported as `n/a`, not 0. The metrics are computed at **observation level** and at **cell level**. A cell's label is "rogue" if any rogue transmission shares its fingerprint, which is the case for clones.

**Execution time:** `time.perf_counter()` around each observation's rule evaluation, giving µs per observation, plus the total per run and observations per second.

### 5.5 Radio model
- Macro path loss: `PL = 128.1 + 37.6 log10(d_km)` (3GPP TR 36.814 / 38.901 UMa form).
- Log-normal shadowing with σ = 6 dB.
- SINR = S / (N + 0.5·ΣI).
- Throughput is a Shannon bound with a 0.75 implementation factor, capped at 7.4 b/s/Hz.

The detector uses the same deterministic `PL(d)` as its expectation for R4.

---

## 6. REST API

| Method & path | Purpose |
|---|---|
| `GET /api/health` | status |
| `GET /api/scenarios` | scenario catalogue |
| `POST /api/scenarios/<key>/run` `{seed?}` | simulate + detect + evaluate one scenario |
| `POST /api/run-all` | run all 7 scenarios |
| `POST /api/reset` | clear all runs |
| `GET /api/runs`, `GET /api/runs/<id>` | detection history / one run with metrics |
| `POST /api/runs/<id>/redetect` | re-run detection with the current config |
| `GET /api/summary?run_id=` | KPI values |
| `GET /api/stations?run_id=` | base stations with registry status and verdict |
| `GET /api/alerts?run_id=`, `POST /api/alerts/<id>/ack` | security alerts / acknowledge |
| `GET /api/observations?run_id=&classification=&limit=` | observation records with detection results |
| `GET /api/charts?run_id=` | aggregated chart data |
| `GET /api/evaluation` | latest run of each scenario + pooled metrics |
| `GET /api/registry` | authorized PLMNs and cells |
| `GET /api/config`, `PUT /api/config` | read / update (validated) detection config; `{reset:true}` restores defaults |
| `GET /api/runs/<id>/export.csv` | labelled dataset export (marked SIMULATED) |

---

## 7. Test results

Measured on Windows 11 with Python 3.13.9, Flask 3.1.3 and Microsoft Edge (headless).

### 7.1 Automated tests: `python -m pytest -q`: **34 passed**
- `tests/test_detection.py` (14): each rule R1–R10 and the legitimate exemptions (roaming PLMN, emergency NIA0); the rule that no single indicator gives High Risk; configurable thresholds; that ground truth is ignored; cell-level UE corroboration.
- `tests/test_metrics.py` (3): confusion matrix, metric formulas, undefined metrics, positive-class switch.
- `tests/test_scenarios.py` (11): reproducibility; that the rogue simulator produces records only; multi-UE generation; **each of the 7 scenarios against its expected outcome**; re-detection after a threshold change.
- `tests/test_api.py` (6): every endpoint, input validation (bad seed, bad thresholds, unknown scenario), acknowledge, CSV export, run-all/reset, and config re-evaluation.

### 7.2 Browser end-to-end test: `scripts/e2e_browser_test.mjs`: **12/12 passed**
This test drives a real headless Edge through the Chrome DevTools Protocol against the running server. It checks that:
1. the page loads, with 9 Chart.js charts and 6 KPI tiles;
2. running a scenario from the UI works;
3. alerts appear and the acknowledge button works;
4. the observation filter and the detail drawer work;
5. CSV export works;
6. saving a config change re-evaluates stored runs, and restoring defaults works;
7. an invalid config shows an error message;
8. clicking a history row switches the viewed run;
9. the theme toggle works;
10. clear history and run all work;
11. at 390 px width there is no horizontal scroll;
12. there are **zero uncaught JavaScript errors**.

### 7.3 Detection results (SIMULATED data, default seeds): `scripts/run_evaluation.py`

| Scenario | Obs | TP | FP | TN | FN | Detection rate | FPR | Accuracy | Precision | Cells TP/FP/FN | µs/obs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1. Normal legitimate network | 566 | 0 | 1 | 565 | 0 | n/a | 0.2% | 99.8% | 0.0% | 0/0/0 | 10.8 |
| 2. Unknown cell identity | 564 | 59 | 0 | 505 | 0 | 100.0% | 0.0% | 100.0% | 100.0% | 1/0/0 | 11.9 |
| 3. Unexpected PLMN | 580 | 55 | 0 | 525 | 0 | 100.0% | 0.0% | 100.0% | 100.0% | 1/0/0 | 10.5 |
| 4. Authentication failure | 587 | 14 | 0 | 508 | 65 | 17.7% | 0.0% | 88.9% | 100.0% | 1/0/0 | 9.3 |
| 5. Multiple simultaneous anomalies | 572 | 213 | 0 | 359 | 0 | 100.0% | 0.0% | 100.0% | 100.0% | 1/0/0 | 10.2 |
| 6. False-positive test | 580 | 0 | 8 | 572 | 0 | n/a | 1.4% | 98.6% | 0.0% | 0/1/0 | 9.7 |
| 7. Mixed evaluation set | 1170 | 455 | 1 | 625 | 89 | 83.6% | 0.2% | 92.3% | 99.8% | 5/0/0 | 9.5 |
| **All scenarios pooled** | **4619** | 796 | 10 | 3659 | 154 | **83.8%** | **0.3%** | **96.5%** | **98.8%** | | |

Over 10 additional random seeds per scenario, the mixed set averaged a detection rate of **88.0 % ± 2.9** and an FPR of **0.1 % ± 0.2**. The full table is in `reports/evaluation_report.md`.

### 7.4 Interpreting the results
- **Every rogue cell was found at cell level** (cells TP 9, FN 0 across all scenarios). Scenario 5 and three of the five rogues in the mixed set were rated **High Risk**. Single-indicator rogues (scenarios 2, 3, 4) were correctly capped at **Suspicious**.
- **Observation-level misses are real and expected.** In scenario 4 the rogue copies the legitimate cell's PLMN, NCI, PCI, TAC and ARFCN exactly and sits next to it. A passive measurement of it cannot be told apart from the real cell. Only UEs that try to register see the AKA failure. This shows why authentication-layer evidence matters (TR 33.809).
- **False positives have explainable causes.**
  - Scenario 6's single cell-level false alert (Suspicious, never High Risk) is the cell whose PCI was re-planned while the registry was not updated. Seen from far away, it combines a parameter mismatch (20) with a location inconsistency (20). This shows that **registry freshness** matters in practice.
  - The remaining observation-level false positives are rare combinations of strong shadowing with a distant measurement. UE corroboration filters them out at cell level.
- **Throughput:** sessions on rogue cells averaged under 1 Mbps, against roughly 75–90 Mbps on legitimate cells, because the rogue has no core network.

---

## 8. Screenshots
| | |
|---|---|
| Overview, mixed set (light) ![](docs/screenshots/01_overview_mixed.png) | Overview, multiple anomalies (dark) ![](docs/screenshots/02_overview_multi_dark.png) |
| Security alerts ![](docs/screenshots/03_alerts.png) | Base stations ![](docs/screenshots/04_stations.png) |
| UE observations ![](docs/screenshots/05_observations.png) | Evaluation ![](docs/screenshots/06_evaluation.png) |
| Configuration ![](docs/screenshots/07_configuration.png) | Detection history ![](docs/screenshots/08_history.png) |
| Observation detail drawer ![](docs/screenshots/09_observation_drawer.png) | Phone width ![](docs/screenshots/10_mobile_overview.png) |

---

## 9. Limitations
- **The data is synthetic.** The radio, mobility and protocol models are deliberately simplified (no 3D antennas, no handover signalling, no timing advance, no RRC/NAS message-level detail). The metrics describe the detector *on this model only*.
- **Rule weights are hand-set**, not learned. They are justified per rule above and can be tuned in the UI. A natural extension is to fit them, for example with logistic regression, on a labelled training split and evaluate on a held-out split.
- **Perfect clones are hard.** A co-located exact clone that never interacts with UEs cannot be detected from broadcast data alone, in this simulation or in reality.
- **Cells are identified by broadcast fingerprint.** A clone and its original are therefore merged into one cell record, as an operator would see them.
- **The registry is the root of trust.** A stale registry causes false positives (scenario 6).
