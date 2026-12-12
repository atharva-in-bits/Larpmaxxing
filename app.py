"""Flask app: serves the dashboard and the JSON API it uses.

python app.py  ->  http://127.0.0.1:5000
"""
import copy
import csv
import io
import json
from collections import Counter, defaultdict

from flask import Flask, Response, jsonify, render_template, request

import config
import pipeline
from database import db
from detection.classifier import LEVELS, validate_thresholds
from detection.engine import DetectionEngine, fingerprint
from detection.rules import CATEGORY_LABELS
from simulator.network_5g import SimulationManager
from simulator.scenarios import SCENARIOS


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path or config.DB_PATH
    db.init_db(app.config["DB_PATH"])
    sim_manager = SimulationManager()

    def conn_ctx():
        return db.session(app.config["DB_PATH"])

    def latest_run_id(conn, scenario_key=None):
        if scenario_key:
            row = conn.execute("SELECT id FROM runs WHERE scenario_key=? ORDER BY id DESC LIMIT 1", (scenario_key,)).fetchone()
        else:
            row = conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()
        return row["id"] if row else None

    def resolve_run(conn):
        rid = request.args.get("run_id", type=int)
        return rid if rid else latest_run_id(conn)

    def run_row(conn, rid):
        r = conn.execute("SELECT r.*, s.name AS scenario_name FROM runs r JOIN scenarios s ON s.key=r.scenario_key WHERE r.id=?",
                         (rid,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["metrics"] = json.loads(d.pop("metrics_json") or "null")
        d["config"] = json.loads(d.pop("config_json"))
        if d["metrics"]:
            d["metrics"].pop("cells", None)
        return d

    # ------------------------------------------------------------------ pages
    @app.get("/")
    def live_page():
        return render_template("live.html")

    @app.get("/analysis")
    @app.get("/analysis.html")
    def analysis_page():
        return render_template("dashboard.html")

    @app.get("/architecture")
    @app.get("/5g-architecture")
    def architecture_page():
        return render_template("architecture.html")

    # -------------------------------------------------------- live simulation
    LIVE_FIELDS = {
        "step": 0, "ue_id": None, "ue_x_km": None, "ue_y_km": None, "event": "camp",
        "plmn": None, "nci": None, "pci": None, "tac": None, "arfcn": None,
        "rsrp_dbm": None, "reselection_priority": 0, "auth_result": "not_attempted",
        "cipher_alg": None, "integrity_alg": None, "identity_request": "none",
        "reject_cause": None, "redirect_rat": None, "emergency": 0,
    }
    LIVE_REQUIRED = ("ue_id", "ue_x_km", "ue_y_km", "plmn", "nci", "pci", "tac", "arfcn", "rsrp_dbm")

    @app.post("/api/live/analyze")
    def live_analyze():
        """Run the detector on observations sent by the live simulation page.

        Nothing is stored: the page keeps a sliding window of recent phone reports
        and sends it here; we return the per-report results and the per-cell verdicts.
        """
        body = request.get_json(silent=True) or {}
        raw = body.get("observations")
        if not isinstance(raw, list) or len(raw) > 2000:
            return jsonify({"error": "observations must be a list of at most 2000 reports"}), 400
        obs = []
        for i, o in enumerate(raw):
            if not isinstance(o, dict) or any(o.get(k) is None for k in LIVE_REQUIRED):
                return jsonify({"error": f"report {i} is missing one of {', '.join(LIVE_REQUIRED)}"}), 400
            rec = {k: o.get(k, d) for k, d in LIVE_FIELDS.items()}
            try:
                for k in ("step", "nci", "pci", "tac", "arfcn", "reselection_priority"):
                    rec[k] = int(rec[k])
                for k in ("ue_x_km", "ue_y_km", "rsrp_dbm"):
                    rec[k] = float(rec[k])
            except (TypeError, ValueError):
                return jsonify({"error": f"report {i} has a non-numeric value"}), 400
            obs.append(rec)
        with conn_ctx() as conn:
            engine = DetectionEngine(db.load_registry(conn), db.get_detection_config(conn))
        results, total_ms = engine.analyze_batch(obs)
        cells = engine.aggregate_cells(obs, results)
        for c in cells:
            c.pop("label", None)
        return jsonify({"results": [{k: r[k] for k in ("score", "classification", "indicators", "categories")}
                                    for r in results],
                        "cells": cells, "total_ms": round(total_ms, 3)})

    def _sim_id(body=None):
        if isinstance(body, dict) and body.get("sim_id"):
            return str(body["sim_id"])
        return request.args.get("sim_id") or "default"

    def _get_or_create_sim(sim_id):
        with conn_ctx() as conn:
            reg = db.load_registry(conn)
            cfg = db.get_detection_config(conn)
        return sim_manager.get_or_create(sim_id, reg, cfg)

    @app.post("/api/live/sim/start")
    def live_sim_start():
        body = request.get_json(silent=True) or {}
        sim_id = _sim_id(body)
        seed = body.get("seed")
        if seed is not None:
            try:
                seed = int(seed)
            except (TypeError, ValueError):
                return jsonify({"error": "seed must be an integer"}), 400
        with conn_ctx() as conn:
            reg = db.load_registry(conn)
            cfg = db.get_detection_config(conn)
        sim = sim_manager.start(sim_id, reg, cfg, seed=seed)
        if any(k in body for k in ("suci", "block2g", "detect")):
            sim.set_defences(suci=body.get("suci"), block2g=body.get("block2g"), detect=body.get("detect"))
        snap = sim.snapshot(since_log_seq=0)
        snap["sim_id"] = sim_id
        return jsonify(snap)

    @app.post("/api/live/sim/step")
    def live_sim_step():
        body = request.get_json(silent=True) or {}
        sim_id = _sim_id(body)
        try:
            dt = float(body.get("dt", 0.2))
        except (TypeError, ValueError):
            return jsonify({"error": "dt must be numeric"}), 400
        since_log_seq = int(body.get("since_log_seq", 0) or 0)
        sim = _get_or_create_sim(sim_id)
        sim.step(dt)
        snap = sim.snapshot(since_log_seq=since_log_seq)
        snap["sim_id"] = sim_id
        return jsonify(snap)

    @app.post("/api/live/sim/fake")
    def live_sim_fake():
        body = request.get_json(silent=True) or {}
        sim_id = _sim_id(body)
        action = body.get("action", "launch")
        since_log_seq = int(body.get("since_log_seq", 0) or 0)
        sim = _get_or_create_sim(sim_id)
        if action == "launch":
            sim.launch_fake(
                attack=body.get("attack", "imsi"),
                clone=bool(body.get("clone", True)),
                boost=float(body.get("boost", 25.0)),
            )
        elif action == "remove":
            sim.remove_fake()
        elif action == "update":
            sim.update_fake(
                x=body.get("x"),
                y=body.get("y"),
                boost=body.get("boost"),
                moved=bool(body.get("moved", False)),
            )
        else:
            return jsonify({"error": f"unknown action '{action}'"}), 400
        snap = sim.snapshot(since_log_seq=since_log_seq)
        snap["sim_id"] = sim_id
        return jsonify(snap)

    @app.post("/api/live/sim/config")
    def live_sim_config():
        body = request.get_json(silent=True) or {}
        sim_id = _sim_id(body)
        since_log_seq = int(body.get("since_log_seq", 0) or 0)
        sim = _get_or_create_sim(sim_id)
        sim.set_defences(suci=body.get("suci"), block2g=body.get("block2g"), detect=body.get("detect"))
        snap = sim.snapshot(since_log_seq=since_log_seq)
        snap["sim_id"] = sim_id
        return jsonify(snap)

    @app.get("/api/live/sim/state")
    def live_sim_state():
        req_id = request.args.get("sim_id")
        since_log_seq = request.args.get("since_log_seq", 0, type=int)
        if req_id:
            sim_id = req_id
            sim = _get_or_create_sim(sim_id)
        else:
            latest_id, latest_sim = sim_manager.get_latest()
            if latest_sim is not None:
                sim_id, sim = latest_id, latest_sim
            else:
                sim_id = "default"
                sim = _get_or_create_sim(sim_id)
        snap = sim.snapshot(since_log_seq=since_log_seq)
        snap["sim_id"] = sim_id
        return jsonify(snap)

    # --------------------------------------------------------------- metadata
    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "data_source": "SIMULATED"})

    @app.get("/api/scenarios")
    def scenarios():
        return jsonify([{"key": k, "name": v["name"], "description": v["description"], "expected": v["expected"],
                         "default_seed": v["seed"], "ues": v["ues"], "steps": v["steps"],
                         "rogue_profiles": [r["profile"] for r in v["rogues"]]} for k, v in SCENARIOS.items()])

    @app.get("/api/registry")
    def registry():
        with conn_ctx() as conn:
            reg = db.load_registry(conn)
        return jsonify({"plmns": list(reg["plmns"].values()), "cells": list(reg["cells"].values())})

    @app.get("/api/config")
    def get_config():
        with conn_ctx() as conn:
            return jsonify(db.get_detection_config(conn))

    @app.put("/api/config")
    def put_config():
        body = request.get_json(force=True, silent=True) or {}
        if body.get("reset"):
            cfg = copy.deepcopy(config.DEFAULT_DETECTION_CONFIG)
        else:
            cfg = db.merge_config(config.DEFAULT_DETECTION_CONFIG, body)
            try:
                for k in cfg["thresholds"]:
                    cfg["thresholds"][k] = int(cfg["thresholds"][k]) if k.startswith(("min_",)) else float(cfg["thresholds"][k])
                for k in cfg["weights"]:
                    cfg["weights"][k] = float(cfg["weights"][k])
                    if not 0 <= cfg["weights"][k] <= 100:
                        return jsonify({"error": f"weight {k} must be 0..100"}), 400
                for k in cfg["params"]:
                    cfg["params"][k] = float(cfg["params"][k])
            except (TypeError, ValueError) as exc:
                return jsonify({"error": f"invalid number: {exc}"}), 400
            if cfg["positive_class"] not in ("suspicious", "high_risk"):
                return jsonify({"error": "positive_class must be 'suspicious' or 'high_risk'"}), 400
            errors = validate_thresholds(cfg["thresholds"])
            if errors:
                return jsonify({"error": "; ".join(errors)}), 400
        with conn_ctx() as conn:
            db.set_detection_config(conn, cfg)
            rerun = pipeline.redetect_all(conn) if body.get("reevaluate", True) else []
        return jsonify({"config": cfg, "re_evaluated_runs": rerun})

    # ------------------------------------------------------------------- runs
    @app.post("/api/scenarios/<key>/run")
    def run(key):
        if key not in SCENARIOS:
            return jsonify({"error": f"unknown scenario '{key}'"}), 404
        body = request.get_json(silent=True) or {}
        seed = body.get("seed")
        if seed in ("", None):
            seed = None
        else:
            try:
                seed = int(seed)
            except (TypeError, ValueError):
                return jsonify({"error": "seed must be an integer"}), 400
        with conn_ctx() as conn:
            rid = pipeline.run_scenario(conn, key, seed)
            return jsonify(run_row(conn, rid)), 201

    @app.post("/api/run-all")
    def run_all():
        with conn_ctx() as conn:
            ids = pipeline.run_all(conn)
        return jsonify({"runs": ids}), 201

    @app.post("/api/reset")
    def reset():
        with conn_ctx() as conn:
            db.reset_runs(conn)
        return jsonify({"status": "cleared"})

    @app.get("/api/runs")
    def runs():
        with conn_ctx() as conn:
            rows = conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 200").fetchall()
            out = []
            for r in rows:
                d = run_row(conn, r["id"])
                counts = {lvl: 0 for lvl in ("Suspicious", "High Risk")}
                for a in conn.execute("SELECT severity, COUNT(*) n FROM alerts WHERE run_id=? GROUP BY severity", (r["id"],)):
                    counts[a["severity"]] = a["n"]
                d["alert_counts"] = counts
                out.append(d)
        return jsonify(out)

    @app.get("/api/runs/<int:rid>")
    def run_detail(rid):
        with conn_ctx() as conn:
            d = run_row(conn, rid)
        return (jsonify(d), 200) if d else (jsonify({"error": "not found"}), 404)

    @app.post("/api/runs/<int:rid>/redetect")
    def redetect(rid):
        with conn_ctx() as conn:
            if not run_row(conn, rid):
                return jsonify({"error": "not found"}), 404
            pipeline.detect_run(conn, rid)
            return jsonify(run_row(conn, rid))

    # --------------------------------------------------------------- summary
    @app.get("/api/summary")
    def summary():
        with conn_ctx() as conn:
            rid = resolve_run(conn)
            if not rid:
                return jsonify({"run": None})
            run = run_row(conn, rid)
            cells = json.loads(conn.execute("SELECT metrics_json FROM runs WHERE id=?", (rid,)).fetchone()[0])["cells"]
            stations = conn.execute("SELECT kind, COUNT(*) n FROM base_stations WHERE run_id=? GROUP BY kind", (rid,)).fetchall()
            alerts = conn.execute("SELECT severity, COUNT(*) n FROM alerts WHERE run_id=? GROUP BY severity", (rid,)).fetchall()
            sev = {a["severity"]: a["n"] for a in alerts}
            det = conn.execute("SELECT AVG(score) avg, MAX(score) mx, COUNT(*) n FROM detection_results WHERE run_id=?", (rid,)).fetchone()
            reg = db.load_registry(conn)
            authorized_observed = sum(1 for c in cells if (c["plmn"], c["nci"]) in reg["cells"]
                                      and c["pci"] == reg["cells"][(c["plmn"], c["nci"])]["pci"])
        return jsonify({
            "run": run,
            "total_base_stations": sum(s["n"] for s in stations),
            "stations_by_kind": {s["kind"]: s["n"] for s in stations},
            "observed_cells": len(cells),
            "authorized_cells_registry": len(reg["cells"]),
            "authorized_cells_observed": authorized_observed,
            "suspicious_cells": sev.get("Suspicious", 0),
            "high_risk_alerts": sev.get("High Risk", 0),
            "avg_anomaly_score": round(det["avg"] or 0, 2),
            "max_anomaly_score": det["mx"] or 0,
            "observations": det["n"],
            "data_source": "SIMULATED",
        })

    @app.get("/api/stations")
    def stations():
        with conn_ctx() as conn:
            rid = resolve_run(conn)
            if not rid:
                return jsonify([])
            reg = db.load_registry(conn)
            cells = {c["fingerprint"]: c for c in json.loads(
                conn.execute("SELECT metrics_json FROM runs WHERE id=?", (rid,)).fetchone()[0])["cells"]}
            out = []
            for s in conn.execute("SELECT * FROM base_stations WHERE run_id=? ORDER BY id", (rid,)):
                d = dict(s)
                d["profile"] = json.loads(d.pop("profile_json"))
                d["in_registry"] = (d["plmn"], d["nci"]) in reg["cells"]
                v = cells.get(fingerprint(d))
                d["verdict"] = v["classification"] if v else "Not observed"
                d["verdict_score"] = v["score"] if v else None
                d["shares_fingerprint"] = bool(v and v["label"] == 1 and d["label"] == 0)
                out.append(d)
        return jsonify(out)

    @app.get("/api/alerts")
    def alerts():
        with conn_ctx() as conn:
            rid = resolve_run(conn)
            rows = conn.execute("SELECT * FROM alerts WHERE run_id=? ORDER BY score DESC", (rid,)).fetchall() if rid else []
        out = []
        for r in rows:
            d = dict(r)
            d["indicators"] = json.loads(d.pop("indicators_json"))
            out.append(d)
        return jsonify(out)

    @app.post("/api/alerts/<int:aid>/ack")
    def ack(aid):
        with conn_ctx() as conn:
            cur = conn.execute("UPDATE alerts SET acknowledged = 1 - acknowledged WHERE id=?", (aid,))
            if cur.rowcount == 0:
                return jsonify({"error": "not found"}), 404
            row = conn.execute("SELECT id, acknowledged FROM alerts WHERE id=?", (aid,)).fetchone()
        return jsonify(dict(row))

    @app.get("/api/observations")
    def observations():
        limit = min(request.args.get("limit", 200, type=int), 5000)
        cls = request.args.get("classification")
        with conn_ctx() as conn:
            rid = resolve_run(conn)
            if not rid:
                return jsonify([])
            q = ("SELECT o.*, d.score, d.classification, d.indicators_json, d.exec_us FROM ue_observations o "
                 "JOIN detection_results d ON d.observation_id=o.id WHERE o.run_id=?")
            args = [rid]
            if cls in LEVELS:
                q += " AND d.classification=?"
                args.append(cls)
            q += " ORDER BY d.score DESC, o.id LIMIT ?"
            args.append(limit)
            rows = conn.execute(q, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["indicators"] = json.loads(d.pop("indicators_json"))
            out.append(d)
        return jsonify(out)

    @app.get("/api/charts")
    def charts():
        with conn_ctx() as conn:
            rid = resolve_run(conn)
            if not rid:
                return jsonify({})
            rows = conn.execute(
                "SELECT o.step, o.event, o.label, o.dl_throughput_mbps, o.ue_id, o.ue_x_km, o.ue_y_km, d.score, d.classification, d.indicators_json "
                "FROM ue_observations o JOIN detection_results d ON d.observation_id=o.id WHERE o.run_id=?", (rid,)).fetchall()
            cfg = json.loads(conn.execute("SELECT config_json FROM runs WHERE id=?", (rid,)).fetchone()[0])
            stations = [dict(s) for s in conn.execute(
                "SELECT uid, name, kind, plmn, nci, pci, tac, arfcn, x_km, y_km FROM base_stations WHERE run_id=?", (rid,))]
            cells = {c["fingerprint"]: c for c in json.loads(
                conn.execute("SELECT metrics_json FROM runs WHERE id=?", (rid,)).fetchone()[0])["cells"]}

        class_counts = Counter(r["classification"] for r in rows)
        bins = [0] * 10
        for r in rows:
            bins[min(int(r["score"] // 10), 9)] += 1
        rule_counts = Counter()
        cat_counts = Counter()
        for r in rows:
            for i in json.loads(r["indicators_json"]):
                rule_counts[i["rule"]] += 1
                cat_counts[i["category"]] += 1
        steps = defaultdict(list)
        for r in rows:
            steps[r["step"]].append(r)
        timeline = [{"step": s, "mean": round(sum(x["score"] for x in v) / len(v), 2),
                     "max": max(x["score"] for x in v),
                     "alerts": sum(1 for x in v if x["classification"] != "Normal")} for s, v in sorted(steps.items())]
        thr = defaultdict(list)
        for r in rows:
            if r["dl_throughput_mbps"] is not None:
                thr[r["classification"]].append(r["dl_throughput_mbps"])
        throughput = {lvl: {"mean": round(sum(v) / len(v), 2) if v else None, "n": len(v)}
                      for lvl in LEVELS for v in [thr.get(lvl, [])]}
        events = Counter(r["event"] for r in rows)
        last_step = max(steps) if steps else 0
        ue_positions = {}
        for r in rows:
            if r["step"] == last_step:
                ue_positions[r["ue_id"]] = (r["ue_x_km"], r["ue_y_km"])
        for s in stations:
            v = cells.get(fingerprint(s))
            s["verdict"] = v["classification"] if v else "Not observed"
        return jsonify({
            "run_id": rid,
            "thresholds": cfg["thresholds"],
            "classification_counts": {lvl: class_counts.get(lvl, 0) for lvl in LEVELS},
            "score_histogram": {"labels": [f"{i * 10}-{i * 10 + 9 if i < 9 else 100}" for i in range(10)], "counts": bins},
            "rule_counts": dict(rule_counts.most_common()),
            "category_counts": {CATEGORY_LABELS[k]: v for k, v in cat_counts.most_common()},
            "timeline": timeline,
            "throughput_by_class": throughput,
            "event_counts": dict(events),
            "map": {"stations": stations, "ues": [{"id": k, "x": v[0], "y": v[1]} for k, v in ue_positions.items()],
                    "area_km": config.AREA_KM},
        })

    @app.get("/api/evaluation")
    def evaluation():
        """Latest run of every scenario + aggregate over them."""
        with conn_ctx() as conn:
            out = []
            for key in SCENARIOS:
                rid = latest_run_id(conn, key)
                if rid:
                    out.append(run_row(conn, rid))
        agg = Counter()
        for r in out:
            for k in ("tp", "fp", "tn", "fn"):
                agg[k] += r["metrics"]["observation_level"][k]
        from evaluation.metrics import metrics_from_confusion
        overall = metrics_from_confusion(dict(agg)) if out else None
        return jsonify({"scenarios": out, "overall_observation_level": overall, "data_source": "SIMULATED"})

    @app.get("/api/runs/<int:rid>/export.csv")
    def export_csv(rid):
        with conn_ctx() as conn:
            rows = conn.execute(
                "SELECT o.*, d.score, d.classification, d.n_categories FROM ue_observations o "
                "JOIN detection_results d ON d.observation_id=o.id WHERE o.run_id=? ORDER BY o.id", (rid,)).fetchall()
        if not rows:
            return jsonify({"error": "not found"}), 404
        buf = io.StringIO()
        w = csv.writer(buf)
        buf.write("# SIMULATED DATA (generated by the simulator, not real measurements)\r\n")
        w.writerow(rows[0].keys())
        for r in rows:
            w.writerow(list(r))
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=run_{rid}_labelled_dataset.csv"})

    return app


def seed_if_empty(db_path=None):
    """Run every test scenario once if the database has no runs yet."""
    with db.session(db_path or config.DB_PATH) as c:
        if c.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0:
            print("Seeding: running all test scenarios once ...")
            pipeline.run_all(c)


if __name__ == "__main__":
    application = create_app()
    seed_if_empty()
    application.run(host="127.0.0.1", port=5000, debug=False)
