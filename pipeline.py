"""Glue code: simulate a scenario, store it, run detection, raise alerts and
compute metrics."""
import json
from datetime import datetime, timezone

from database import db
from detection.engine import DetectionEngine
from evaluation.metrics import evaluate_run
from simulator.scenarios import SCENARIOS, build_scenario

OBS_COLUMNS = ["step", "ue_id", "ue_x_km", "ue_y_km", "event", "plmn", "nci", "pci", "tac", "arfcn",
               "rsrp_dbm", "rsrq_db", "sinr_db", "reselection_priority", "auth_result", "cipher_alg",
               "integrity_alg", "identity_request", "reject_cause", "redirect_rat", "emergency",
               "dl_throughput_mbps", "latency_ms", "source_uid", "label"]


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run_scenario(conn, key, seed=None):
    if key not in SCENARIOS:
        raise KeyError(f"Unknown scenario '{key}'")
    cfg = db.get_detection_config(conn)
    stations, observations, seed = build_scenario(key, seed)
    n_ues = len({o["ue_id"] for o in observations})

    cur = conn.execute(
        "INSERT INTO runs (scenario_key, seed, started_at, n_stations, n_ues, n_observations, config_json) "
        "VALUES (?,?,?,?,?,?,?)",
        (key, seed, _now(), len(stations), n_ues, len(observations), json.dumps(cfg)))
    run_id = cur.lastrowid

    for s in stations:
        d = s.to_dict()
        d["profile_json"] = json.dumps(d.pop("profile"))
        conn.execute(
            """INSERT INTO base_stations (run_id, uid, name, kind, plmn, gnb_id, nci, pci, tac, arfcn, band,
               x_km, y_km, tx_power_dbm, cipher_alg, integrity_alg, reselection_priority, profile_json, label)
               VALUES (:run_id,:uid,:name,:kind,:plmn,:gnb_id,:nci,:pci,:tac,:arfcn,:band,:x_km,:y_km,
               :tx_power_dbm,:cipher_alg,:integrity_alg,:reselection_priority,:profile_json,:label)""",
            dict(d, run_id=run_id))

    placeholders = ",".join("?" * (len(OBS_COLUMNS) + 1))
    for o in observations:
        cur = conn.execute(f"INSERT INTO ue_observations (run_id,{','.join(OBS_COLUMNS)}) VALUES ({placeholders})",
                           [run_id] + [o[c] for c in OBS_COLUMNS])
        o["id"] = cur.lastrowid

    detect_run(conn, run_id, observations, cfg)
    return run_id


def load_observations(conn, run_id):
    rows = conn.execute("SELECT * FROM ue_observations WHERE run_id=? ORDER BY id", (run_id,)).fetchall()
    return [dict(r) for r in rows]


def detect_run(conn, run_id, observations=None, cfg=None):
    """(Re)run detection, classification, alerting and evaluation for a stored run."""
    cfg = cfg or db.get_detection_config(conn)
    observations = observations if observations is not None else load_observations(conn, run_id)
    engine = DetectionEngine(db.load_registry(conn), cfg)
    results, total_ms = engine.analyze_batch(observations)
    cells = engine.aggregate_cells(observations, results)

    conn.execute("DELETE FROM detection_results WHERE run_id=?", (run_id,))
    conn.execute("DELETE FROM alerts WHERE run_id=?", (run_id,))
    conn.executemany(
        "INSERT INTO detection_results (run_id, observation_id, score, classification, n_categories, indicators_json, exec_us) "
        "VALUES (?,?,?,?,?,?,?)",
        [(run_id, o["id"], r["score"], r["classification"], r["n_categories"], json.dumps(r["indicators"]), r["exec_us"])
         for o, r in zip(observations, results)])
    now = _now()
    for c in cells:
        if c["is_alert"]:
            conn.execute(
                """INSERT INTO alerts (run_id, fingerprint, plmn, nci, pci, tac, arfcn, severity, score, ue_count,
                   obs_count, indicators_json, first_step, last_step, label, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (run_id, c["fingerprint"], c["plmn"], c["nci"], c["pci"], c["tac"], c["arfcn"], c["classification"],
                 c["score"], c["ue_count"], c["obs_count"], json.dumps(c["indicators"]), c["first_step"],
                 c["last_step"], c["label"], now))

    metrics = evaluate_run(observations, results, cells, total_ms, cfg["positive_class"])
    metrics["cells"] = [{k: c[k] for k in ("fingerprint", "plmn", "nci", "pci", "score", "classification",
                                           "ue_count", "obs_count", "categories", "label")} for c in cells]
    conn.execute("UPDATE runs SET detection_ms=?, metrics_json=?, config_json=? WHERE id=?",
                 (total_ms, json.dumps(metrics), json.dumps(cfg), run_id))
    return metrics


def run_all(conn):
    return {key: run_scenario(conn, key) for key in SCENARIOS}


def redetect_all(conn):
    ids = [r["id"] for r in conn.execute("SELECT id FROM runs")]
    for rid in ids:
        detect_run(conn, rid)
    return ids
