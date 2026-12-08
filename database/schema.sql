-- 5G Rogue Base Station Detection System - SQLite schema
-- All records are produced by the software simulator (no real RF data).

CREATE TABLE IF NOT EXISTS config (
    key        TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);

-- Test scenarios (labelled dataset definitions)
CREATE TABLE IF NOT EXISTS scenarios (
    key          TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    description  TEXT NOT NULL,
    expected     TEXT NOT NULL,
    params_json  TEXT NOT NULL
);

-- Authorized registry: what the operator knows to be legitimate
CREATE TABLE IF NOT EXISTS authorized_plmns (
    plmn     TEXT PRIMARY KEY,
    operator TEXT NOT NULL,
    role     TEXT NOT NULL CHECK (role IN ('home', 'roaming'))
);

CREATE TABLE IF NOT EXISTS authorized_cells (
    nci                  INTEGER NOT NULL,
    plmn                 TEXT NOT NULL,
    gnb_id               INTEGER NOT NULL,
    name                 TEXT NOT NULL,
    pci                  INTEGER NOT NULL,
    tac                  INTEGER NOT NULL,
    arfcn                INTEGER NOT NULL,
    band                 TEXT NOT NULL,
    x_km                 REAL NOT NULL,
    y_km                 REAL NOT NULL,
    tx_power_dbm         REAL NOT NULL,
    max_range_km         REAL NOT NULL,
    reselection_priority INTEGER NOT NULL,
    PRIMARY KEY (plmn, nci)
);

-- One detection run = one execution of a scenario
CREATE TABLE IF NOT EXISTS runs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scenario_key    TEXT NOT NULL REFERENCES scenarios(key),
    seed            INTEGER NOT NULL,
    started_at      TEXT NOT NULL,
    n_stations      INTEGER NOT NULL DEFAULT 0,
    n_ues           INTEGER NOT NULL DEFAULT 0,
    n_observations  INTEGER NOT NULL DEFAULT 0,
    detection_ms    REAL NOT NULL DEFAULT 0,
    config_json     TEXT NOT NULL,
    metrics_json    TEXT
);

-- Simulated base stations present during a run (legitimate + rogue)
CREATE TABLE IF NOT EXISTS base_stations (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id               INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    uid                  TEXT NOT NULL,
    name                 TEXT NOT NULL,
    kind                 TEXT NOT NULL CHECK (kind IN ('legitimate', 'rogue')),
    plmn                 TEXT NOT NULL,
    gnb_id               INTEGER NOT NULL,
    nci                  INTEGER NOT NULL,
    pci                  INTEGER NOT NULL,
    tac                  INTEGER NOT NULL,
    arfcn                INTEGER NOT NULL,
    band                 TEXT NOT NULL,
    x_km                 REAL NOT NULL,
    y_km                 REAL NOT NULL,
    tx_power_dbm         REAL NOT NULL,
    cipher_alg           TEXT NOT NULL,
    integrity_alg        TEXT NOT NULL,
    reselection_priority INTEGER NOT NULL,
    profile_json         TEXT NOT NULL,
    label                INTEGER NOT NULL      -- ground truth: 1 = rogue, 0 = legitimate
);

-- UE observation records (what simulated phones report)
CREATE TABLE IF NOT EXISTS ue_observations (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id               INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    step                 INTEGER NOT NULL,
    ue_id                TEXT NOT NULL,
    ue_x_km              REAL NOT NULL,
    ue_y_km              REAL NOT NULL,
    event                TEXT NOT NULL,          -- measurement | camp | attach
    plmn                 TEXT NOT NULL,
    nci                  INTEGER NOT NULL,
    pci                  INTEGER NOT NULL,
    tac                  INTEGER NOT NULL,
    arfcn                INTEGER NOT NULL,
    rsrp_dbm             REAL NOT NULL,
    rsrq_db              REAL NOT NULL,
    sinr_db              REAL NOT NULL,
    reselection_priority INTEGER NOT NULL,
    auth_result          TEXT NOT NULL,          -- success | sync_failure | mac_failure | bypass_attempt | not_attempted
    cipher_alg           TEXT,
    integrity_alg        TEXT,
    identity_request     TEXT NOT NULL,          -- none | suci | null_scheme_suci
    reject_cause         INTEGER,
    redirect_rat         TEXT,
    emergency            INTEGER NOT NULL DEFAULT 0,
    dl_throughput_mbps   REAL,
    latency_ms           REAL,
    -- ground truth (never passed to the detection engine)
    source_uid           TEXT NOT NULL,
    label                INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_obs_run ON ue_observations(run_id);

-- Per-observation detection output
CREATE TABLE IF NOT EXISTS detection_results (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    observation_id  INTEGER NOT NULL REFERENCES ue_observations(id) ON DELETE CASCADE,
    score           REAL NOT NULL,
    classification  TEXT NOT NULL CHECK (classification IN ('Normal', 'Suspicious', 'High Risk')),
    n_categories    INTEGER NOT NULL,
    indicators_json TEXT NOT NULL,
    exec_us         REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_det_run ON detection_results(run_id);

-- Cell-level security alerts (aggregated + UE-corroborated)
CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    fingerprint     TEXT NOT NULL,
    plmn            TEXT NOT NULL,
    nci             INTEGER NOT NULL,
    pci             INTEGER NOT NULL,
    tac             INTEGER NOT NULL,
    arfcn           INTEGER NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('Suspicious', 'High Risk')),
    score           REAL NOT NULL,
    ue_count        INTEGER NOT NULL,
    obs_count       INTEGER NOT NULL,
    indicators_json TEXT NOT NULL,
    first_step      INTEGER NOT NULL,
    last_step       INTEGER NOT NULL,
    label           INTEGER NOT NULL,       -- ground truth (for evaluation display only)
    acknowledged    INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_run ON alerts(run_id);
