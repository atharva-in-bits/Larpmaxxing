# 5G Rogue Base Station Detection

A fake (rogue) base station pretends to be a real mobile tower so that phones connect to it. This project simulates a small 5G network, lets you switch on a fake base station, and shows how it gets detected from what the phones report.

- **Step-by-step attack** (home page): an animated walkthrough of how messages travel from a phone to the real tower and the 5G core, how a fake tower hijacks them, and how it gets caught.
- **City simulation** (second tab): ten phones moving around a city map. Launch a fake tower and watch the detector catch it in real time.
- **Analysis dashboard**: runs 7 test scenarios in bulk and measures how accurate the detector is.

Built with Python (Flask, SQLite) and plain HTML/CSS/JavaScript. Both pages use the same rule-based detector.

Live demo: **https://atharva-in-bits.github.io/Larpmaxxing/** (analysis dashboard: [analysis.html](https://atharva-in-bits.github.io/Larpmaxxing/analysis.html))

Everything is simulated. Nothing transmits radio signals or connects to a real network: the rogue stations are just database records that describe what a phone would see. All results below come from this simulation, so they are not real-world numbers.

![Step-by-step attack](docs/screenshots/00_walkthrough.png)

## Running it

You need Python 3.10 or newer. We tested on 3.13 and Windows 11.

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # Linux / macOS
pip install -r requirements.txt

python app.py                   # live simulation: http://127.0.0.1:5000
                                # analysis dashboard: http://127.0.0.1:5000/analysis
```

The first start creates `database/rbs_detection.db` and runs all 7 test scenarios, so the dashboard isn't empty.

Other useful commands:

```bash
python -m pytest -q                              # unit + API tests
python scripts/run_evaluation.py --seeds 10      # writes reports/evaluation_report.md

# browser test and screenshots (app must be running, needs Node 20+ and Edge/Chrome)
node --experimental-websocket scripts/e2e_browser_test.mjs
powershell -ExecutionPolicy Bypass -File scripts/screenshots.ps1
```

### How the live demo works

GitHub Pages can only host static files, so it can't run Flask. Instead, the published site loads [Pyodide](https://pyodide.org) (Python compiled to WebAssembly) and runs our Python code in the visitor's browser. `static/js/pyodide-bridge.js` intercepts the dashboard's `/api/...` calls and passes them to the Flask app running in the browser.

What this means for visitors:

- The first visit downloads about 15 MB and takes a few seconds to start. Later visits are faster.
- Each visitor has their own in-memory database, which resets on reload.

The workflow in `.github/workflows/pages.yml` runs the tests and redeploys on every push to `main`. To try the static build locally:

```bash
python scripts/build_static.py --out _preview/Larpmaxxing
python -m http.server 8077 --directory _preview   # http://127.0.0.1:8077/Larpmaxxing/
```

## The step-by-step attack

The home page follows the rogue base station walkthrough of the [CafeTele 5G threat model](https://www.cafetele.com/labs/5g-security/threat-model/#rogue). It shows four things: your phone, the real tower, a fake tower and the operator's 5G core. Each message travels along the links as a labelled packet, and small dots show the ongoing data traffic. Colours follow the same legend as the reference: blue for legitimate flow, red for the attack, green for the defence.

| Step | What travels where |
|---|---|
| 1. Camped on the real tower | Phone → tower → core: registration, then authentication both ways, then encryption on |
| 2. Attacker raises power | Both towers broadcast "I'm Cell 06"; the fake one is much louder |
| 3. Phone switches to the fake | Phone → fake tower: registration, before any encryption |
| 4. The attack | Steal ID: the fake asks for the phone's ID in clear. Downgrade: also pushes it to 2G. Man-in-the-middle: fake ↔ core relay with encryption switched off. Knock offline: a fake "banned from 5G" reject |
| 5. Detected & blocked | Phone → core: report of the problems; core → phone: "ignore the fake Cell 06" |

Pick one of the four attacks, and switch **Defences** off to see the same attack succeed (ID stolen, phone stuck on 2G, nobody notices). Use Back / Next or click a step to jump around.

## The city simulation

### Quick tour

1. Open the **City simulation** tab. Ten phones (blue) move around and connect to the real towers (blue lines).
2. Pick an attack and press **Launch fake base station**. A red tower appears and phones near it switch over (red dashed lines).
3. Watch the right-hand side: the attack steps light up, and the detector moves from Normal to Suspicious or High Risk as phones report problems. Once it's flagged, the phones go back to real towers.
4. Click any phone to read its messages, drag the red tower around, or switch a defence off and launch again to see what changes.

### Attack steps

The attack follows the five steps of the rogue base station walkthrough on the [CafeTele 5G threat model](https://www.cafetele.com/labs/5g-security/threat-model/#rogue):

1. **Camped on real cell.** Phones are attached to real cells and authenticate normally.
2. **Attacker raises power.** The fake cell broadcasts the same network ID as a real cell, but louder.
3. **Phones switch to the fake.** Phones pick the strongest cell, so they move over.
4. **Capture & downgrade.** The fake asks for the phone's permanent ID and pushes it down to 2G.
5. **Man-in-the-middle.** The fake relays traffic between the phone and the real network and can read it.

You choose what the fake cell does:

| Attack | What the fake cell does | What gives it away |
|---|---|---|
| IMSI catcher | asks for the phone's ID in clear, then tries to authenticate with a forged key | ID request in clear, failed authentication, signal too strong |
| Downgrade to 2G | asks for the ID, then tells the phone to move to GSM | ID request in clear, 2G redirect |
| Man-in-the-middle | relays the real network's authentication, then turns encryption off | encryption/integrity switched off |
| Denial of service | sends a "5G not allowed" reject so the phone gives up | permanent reject cause |

If "Copy a real cell's ID" is unchecked, the fake uses a made-up cell ID, which the detector also catches (unknown cell). You can drag the fake tower around the map and change its power while it runs.

The three defences come from the same page:

- **SUCI concealment**: phones encrypt their permanent ID, so the fake can't read it even if it asks.
- **Block 2G/3G fallback**: phones refuse to be pushed down to GSM.
- **Fake cell detection**: every phone report (registrations, plus measurement reports about neighbouring cells) goes to the detector. When a cell comes out Suspicious or High Risk, the network tells phones to avoid it. Phones also leave a cell by themselves when its authentication check fails, as real phones do.

The page runs the phones in JavaScript, using the same radio model as the Python simulator. Every 1.2 seconds it sends the last 40 seconds of phone reports to `POST /api/live/analyze`, which runs the Python detection engine and returns the per-cell verdicts. The panel on the right explains each verdict in plain words.

## Threat model

We based the attacker behaviours on the false base station material in 3GPP TS 33.501 and TR 33.809. We also wanted to follow the [CafeTele threat model page](https://www.cafetele.com/labs/5g-security/threat-model/#rogue), but couldn't fetch its text automatically because it renders client-side.

| What a rogue station does | What the phone can notice | Rule |
|---|---|---|
| Uses a cell ID the operator never deployed | Cell ID not in the registry | R2 |
| Broadcasts a network code (PLMN) that shouldn't be there | PLMN isn't home or a roaming partner | R1 |
| Copies a real cell's ID somewhere else | Cell heard too far from its site, or too strong | R3, R4 |
| Doesn't have the subscriber key, so authentication fails | AKA MAC failure | R5 |
| Skips authentication | Security Mode Command with no authentication | R5 |
| Turns encryption/integrity off (NEA0/NIA0) | Null security outside an emergency call | R6 |
| Asks for the phone's identity in clear | Null-scheme SUCI request | R7 |
| Pushes the phone down to 2G/3G | Redirect to GSM/UMTS | R8 |
| Sends "permanent" reject causes to lock phones out | Reject #3/#6/#7 | R9 |
| Uses high priority or power to attract phones | Priority above the operator's max | R10 |

## How it's put together

```mermaid
flowchart LR
  subgraph SIM[Simulator]
    L[Legitimate cells]
    R[Rogue cells]
    U[UEs]
  end
  REG[(Authorized registry)]
  DB[(SQLite)]
  DET[Detector<br/>rules + scoring + classifier]
  EV[Evaluation]
  API[Flask API]
  UI[Dashboard]

  L --> REG
  L & R --> U -->|labelled observations| DB
  DB -->|labels removed| DET
  REG --> DET --> DB
  DB --> EV --> DB
  DB <--> API <--> UI
```

```
app.py              Flask API and page routes
pipeline.py         simulate -> store -> detect -> alert -> evaluate
config.py           constants and default detection settings
common/radio.py     path loss / RSRP model
simulator/          legitimate.py, rogue.py, ue.py, scenarios.py
detection/          rules.py (R1-R10), engine.py, classifier.py
evaluation/         metrics.py
database/           schema.sql, db.py
templates/, static/ the live simulation page (live.*) and the analysis dashboard
tests/              pytest tests
scripts/            evaluation report, static build, browser test, screenshots
```

Each observation is stored with its true label (rogue or not), but the engine strips the label before any rule sees it. A test (`test_engine_ignores_ground_truth`) flips the labels and checks that the output doesn't change.

## The simulation

**Legitimate network.** The home operator uses PLMN 001-01 (an ITU test code, so we don't imitate a real operator). It has 12 cells on a 4x3 grid about 3 km apart, in a 12 x 9 km area. A roaming partner (001-02) adds 2 more cells. Each cell has an NR cell ID (22-bit gNB ID + local cell ID), PCI, TAC, ARFCN, site position and reselection priority. The same deployment becomes the registry the detector trusts.

Legitimate cells aren't perfect, because real networks aren't either. We add some SQN resyncs, fallbacks to LTE, SUCI identity requests and emergency calls without encryption (which the standard allows), plus a few MAC failures in the mixed scenario.

**Rogue stations.** There are 8 profiles: `unknown_cell`, `unexpected_plmn`, `auth_failure_clone`, `multi_anomaly`, `clone_remote`, `downgrade_attack`, `dos_reject` and `identity_catcher`. Each sets the PLMN, how the identity is faked (new ID, clone next to the real cell, or clone far away), extra power/priority, authentication behaviour, security algorithms, identity request type, reject cause and redirect.

**Phones.** Each UE does a random walk (0.05-0.35 km per step) and measures every cell:

```
RSRP = P_tx - PL(d) + shadowing + fading
PL(d) = 128.1 + 37.6 log10(d_km)
shadowing ~ N(0, 6 dB), fixed per UE-cell pair;  fading ~ N(0, 1.5 dB)
```

Cells weaker than -125 dBm can't be heard. The UE camps on the best home/roaming cell by `RSRP + 3 dB x priority`, which is why high-priority rogues pull phones in. Each step it reports either a registration attempt (50%) or just camping on its serving cell, and 60% of the time it also reports its strongest neighbour. Throughput uses a capped Shannon formula shared between the UEs on a cell. Rogue cells have no core network behind them, so they give under 1 Mbps.

## The detector

### Rules

Each rule belongs to an evidence category. Weights are the defaults and can all be changed on the Configuration tab.

| Rule | Weight | Category | Fires when |
|---|---|---|---|
| R1 `plmn_unauthorized` | 35 | plmn | PLMN isn't home or a roaming partner |
| R2 `cell_unknown` / `cell_plmn_mismatch` / `cell_param_mismatch` | 30 / 25 / 20 | cell_identity | cell ID not registered / registered under another PLMN / PCI, TAC or ARFCN don't match |
| R3 `location_inconsistent` | 20 | location | UE is further than 4.5 km from the registered site |
| R4 `rsrp_excess` | 10 | radio | signal is over 20 dB stronger than the path loss model predicts (about 3.3x the shadowing std) |
| R5 `auth_mac_failure` / `auth_bypass` / `auth_sync_failure` | 35 / 30 / 8 | authentication | network failed authentication / skipped it / SQN resync (common in normal networks, hence the low weight) |
| R6 `null_integrity` / `null_cipher` | 30 / 15 | security_config | NIA0 / NEA0 outside an emergency call |
| R7 `identity_cleartext` | 25 | identity_privacy | identity requested with the null scheme |
| R8 `redirect_legacy` / `redirect_lte` | 20 / 5 | downgrade | redirect to GSM/UMTS / to LTE (usually legit) |
| R9 `reject_permanent` / `reject_temporary` | 25 / 10 | reject | reject cause #3/#6/#7 / #11/#12/#13/#15 |
| R10 `reselection_priority` | 10 | broadcast_config | priority above the operator max (5) |

### Scoring an observation

```
score = min(100, sum of weights of the rules that fired)

High Risk   if score >= 60 and at least 2 different categories fired
Suspicious  if score >= 25
Normal      otherwise
```

The two-category condition is there because no single indicator should count as proof. Even with its weight set to 100, one rule alone can't produce High Risk; `test_no_single_indicator_is_high_risk` checks this. Two hits from the same category (e.g. NEA0 and NIA0) still count as one category.

We picked the weights so that the common harmless signals stay under 25 even together: SQN resync (8) + LTE redirect (5) + RSRP excess (10) = 23.

### Scoring a cell

Observations are grouped by what the cell broadcasts: (PLMN, NCI, PCI, TAC, ARFCN). For each cell:

```
per UE:     m_u = highest score that UE reported for the cell
cell score: 2nd highest m_u          if 2 or more UEs saw it
            highest m_u * n / 2      if only n < 2 UEs saw it
categories: those reported by at least 2 UEs (or by all of them if fewer)
```

Using the second-highest UE instead of the maximum means one faulty (or lying) phone can't trigger an alert by itself. Cells that come out Suspicious or High Risk become alerts.

### Evaluation

A rogue observation is a positive. A prediction counts as positive if it's Suspicious or High Risk (you can switch this to High Risk only).

```
Detection rate (recall) = TP / (TP + FN)
False positive rate     = FP / (FP + TN)
Accuracy                = (TP + TN) / total
Precision               = TP / (TP + FP)
F1                      = 2PR / (P + R)
```

When a value is undefined, for example recall in a scenario with no rogues, we show `n/a` rather than 0. Metrics are computed per observation and per cell. Timing uses `time.perf_counter()` around the rules for each observation.

## Test scenarios

| # | Scenario | Setup | Expected |
|---|---|---|---|
| 1 | Normal network | 14 legitimate cells | no alerts |
| 2 | Unknown cell | home PLMN, unregistered cell ID, broadcast only | Suspicious (only one indicator) |
| 3 | Unexpected PLMN | PLMN 001-99, with the real roaming partner as a control | 001-99 Suspicious, 001-02 Normal |
| 4 | Authentication failure | exact clone next to a real cell, registrations fail AKA | Suspicious |
| 5 | Multiple anomalies | unknown ID, +15 dB, priority 7, auth bypass, null security, identity in clear, 2G redirect | High Risk |
| 6 | False positive test | legitimate only, with lots of unusual-but-valid events, phones next to antennas, and one cell whose PCI changed but the registry wasn't updated | no High Risk |
| 7 | Mixed set | 50 UEs x 15 steps, 5 different rogues | main metrics |

Each scenario has a fixed default seed, so results are reproducible. You can enter a different seed on the dashboard.

## Results

### Tests

- `pytest`: 38 passed. These cover every rule, the metric formulas, each scenario's expected outcome, every API endpoint, and the live detection endpoint (including bad input). GitHub Actions runs them on every push and pull request.
- Browser test (`scripts/e2e_browser_test.mjs`): 22/22 passed on the local server, the static build and the live GitHub Pages site. On the walkthrough it checks that messages travel, that the fake tower gets detected with defences on and steals the ID with them off, and plays all four attacks to the end. On the city simulation it launches a fake cell and waits for the detector to flag it, checks the SUCI defence, toggles detection, removes the fake, and checks the dark theme. On the dashboard it runs scenarios and checks alerts, the observation drawer, CSV export, config changes, history and theme. It checks phone width on both pages and fails on any JavaScript error.
- We also ran every attack type with defences on and off: in all 12 runs the detector flagged the fake cell and the phones ended up back on real cells.

### Detection (simulated data, default seeds)

| Scenario | Obs | TP | FP | TN | FN | Det. rate | FPR | Accuracy | Precision | Cells TP/FP/FN | µs/obs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1. Normal | 566 | 0 | 1 | 565 | 0 | n/a | 0.2% | 99.8% | 0.0% | 0/0/0 | 10.8 |
| 2. Unknown cell | 564 | 59 | 0 | 505 | 0 | 100% | 0.0% | 100% | 100% | 1/0/0 | 11.9 |
| 3. Unexpected PLMN | 580 | 55 | 0 | 525 | 0 | 100% | 0.0% | 100% | 100% | 1/0/0 | 10.5 |
| 4. Auth failure | 587 | 14 | 0 | 508 | 65 | 17.7% | 0.0% | 88.9% | 100% | 1/0/0 | 9.3 |
| 5. Multiple anomalies | 572 | 213 | 0 | 359 | 0 | 100% | 0.0% | 100% | 100% | 1/0/0 | 10.2 |
| 6. False positive test | 580 | 0 | 8 | 572 | 0 | n/a | 1.4% | 98.6% | 0.0% | 0/1/0 | 9.7 |
| 7. Mixed | 1170 | 455 | 1 | 625 | 89 | 83.6% | 0.2% | 92.3% | 99.8% | 5/0/0 | 9.5 |
| All | 4619 | 796 | 10 | 3659 | 154 | 83.8% | 0.3% | 96.5% | 98.8% | | |

Over 10 extra random seeds, the mixed set averaged 88.0% ± 2.9 detection rate and 0.1% ± 0.2 FPR. See `reports/evaluation_report.md`.

What we take from this:

- All 9 rogue cells were flagged at cell level. Scenario 5 and 3 of the 5 rogues in the mixed set reached High Risk. The single-indicator rogues (scenarios 2-4) stayed at Suspicious, which is what we wanted.
- The low observation-level score in scenario 4 is expected. The clone copies everything the real cell broadcasts and sits right next to it, so a phone that only measures it sees nothing wrong. Only phones that try to register hit the authentication failure.
- The one false alert in scenario 6 is the cell whose PCI changed while the registry wasn't updated. It never reaches High Risk, but it shows that an out-of-date registry causes false alarms.
- The other false positives at observation level come from strong shadowing combined with a far-away measurement. Requiring two UEs filters them out at cell level.

## Screenshots

| | |
|---|---|
| Step-by-step attack ![](docs/screenshots/00_walkthrough.png) | City simulation ![](docs/screenshots/00_live_simulation.png) |
| City simulation, phone width ![](docs/screenshots/00b_live_mobile.png) | |
| Overview (light) ![](docs/screenshots/01_overview_mixed.png) | Overview, multiple anomalies (dark) ![](docs/screenshots/02_overview_multi_dark.png) |
| Alerts ![](docs/screenshots/03_alerts.png) | Base stations ![](docs/screenshots/04_stations.png) |
| UE observations ![](docs/screenshots/05_observations.png) | Evaluation ![](docs/screenshots/06_evaluation.png) |
| Configuration ![](docs/screenshots/07_configuration.png) | History ![](docs/screenshots/08_history.png) |
| Observation details ![](docs/screenshots/09_observation_drawer.png) | Phone width ![](docs/screenshots/10_mobile_overview.png) |

## API

| Endpoint | What it does |
|---|---|
| `GET /api/scenarios` | list scenarios |
| `POST /api/scenarios/<key>/run` | run one scenario (optional `{"seed": n}`) |
| `POST /api/run-all`, `POST /api/reset` | run all 7 / clear history |
| `GET /api/runs`, `GET /api/runs/<id>` | run history / one run with metrics |
| `POST /api/runs/<id>/redetect` | re-run detection with the current settings |
| `GET /api/summary`, `/api/charts`, `/api/stations`, `/api/alerts`, `/api/observations` | dashboard data (take `?run_id=`) |
| `POST /api/alerts/<id>/ack` | acknowledge an alert |
| `GET /api/evaluation` | metrics for the latest run of each scenario |
| `GET /api/registry` | authorized PLMNs and cells |
| `GET /api/config`, `PUT /api/config` | read / change detection settings (`{"reset": true}` restores defaults) |
| `GET /api/runs/<id>/export.csv` | labelled data as CSV |
| `POST /api/live/analyze` | run the detector on phone reports from the live page (nothing is stored) |
| `GET /api/health` | health check |

## Limitations

- The data is synthetic and the models are simple: no 3D antennas, handovers, timing advance or message-level RRC/NAS.
- We set the rule weights by hand. Learning them (e.g. logistic regression on a training split) would be a natural next step.
- A clone sitting right next to the real cell that never talks to phones can't be detected from broadcasts alone, here or in real life.
- A clone and the cell it copies look like the same cell, because cells are identified by what they broadcast.
- The registry is trusted completely, so if it's out of date you get false alarms (scenario 6).
