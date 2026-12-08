"""Scenario-level (integration) tests: each required test scenario behaves as designed."""
import json

import pipeline
from simulator.scenarios import SCENARIOS, build_scenario


def run(conn, key):
    rid = pipeline.run_scenario(conn, key)
    m = json.loads(conn.execute("SELECT metrics_json FROM runs WHERE id=?", (rid,)).fetchone()[0])
    alerts = [dict(a) for a in conn.execute("SELECT * FROM alerts WHERE run_id=?", (rid,))]
    return rid, m, alerts


def test_simulation_is_reproducible():
    _, a, _ = build_scenario("mixed_evaluation")
    _, b, _ = build_scenario("mixed_evaluation")
    assert a == b
    _, c, _ = build_scenario("mixed_evaluation", seed=999)
    assert a != c


def test_rogue_simulator_is_software_only_records():
    stations, obs, _ = build_scenario("multiple_anomalies")
    rogue = [s for s in stations if s.kind == "rogue"]
    assert len(rogue) == 1 and rogue[0].label == 1
    assert any(o["label"] == 1 for o in obs)
    assert {o["event"] for o in obs} <= {"attach", "camp", "measurement"}


def test_ue_simulator_generates_multiple_users():
    _, obs, _ = build_scenario("normal_network")
    assert len({o["ue_id"] for o in obs}) == SCENARIOS["normal_network"]["ues"]
    assert {"attach", "camp", "measurement"} <= {o["event"] for o in obs}


def test_scenario_1_normal_network(conn):
    _, m, alerts = run(conn, "normal_network")
    assert m["observation_level"]["tp"] == 0 and m["observation_level"]["fn"] == 0
    assert alerts == []
    assert m["observation_level"]["false_positive_rate"] < 0.02


def test_scenario_2_unknown_cell(conn):
    _, m, alerts = run(conn, "unknown_cell")
    assert [a["severity"] for a in alerts] == ["Suspicious"]   # single indicator -> never High Risk
    assert alerts[0]["label"] == 1
    assert m["observation_level"]["detection_rate"] == 1.0


def test_scenario_3_unexpected_plmn(conn):
    _, m, alerts = run(conn, "unexpected_plmn")
    assert any(a["plmn"] == "001-99" and a["severity"] == "Suspicious" for a in alerts)
    assert not any(a["plmn"] == "001-02" for a in alerts)      # roaming partner stays Normal
    assert m["cell_level"]["fp"] == 0


def test_scenario_4_auth_failure(conn):
    _, m, alerts = run(conn, "auth_failure")
    assert len(alerts) == 1 and alerts[0]["label"] == 1
    assert "auth_mac_failure" in alerts[0]["indicators_json"]
    o = m["observation_level"]
    # identical broadcast -> measurement-only observations are expected misses
    assert o["fn"] > 0 and o["fp"] == 0


def test_scenario_5_multiple_anomalies(conn):
    _, m, alerts = run(conn, "multiple_anomalies")
    assert any(a["severity"] == "High Risk" and a["label"] == 1 for a in alerts)
    assert m["observation_level"]["detection_rate"] == 1.0


def test_scenario_6_false_positive_test(conn):
    _, m, alerts = run(conn, "false_positive_test")
    o = m["observation_level"]
    assert o["tp"] == 0 and o["fn"] == 0
    assert o["false_positive_rate"] < 0.03
    # an unusual-but-valid situation must never escalate to High Risk
    assert not any(a["severity"] == "High Risk" for a in alerts)


def test_mixed_evaluation(conn):
    _, m, _ = run(conn, "mixed_evaluation")
    o = m["observation_level"]
    assert o["detection_rate"] > 0.8 and o["false_positive_rate"] < 0.02 and o["precision"] > 0.95
    assert m["timing"]["mean_us_per_observation"] > 0
    assert m["data_source"] == "SIMULATED"


def test_redetect_with_new_thresholds_changes_classification(conn):
    from database import db
    rid, before, _ = run(conn, "unknown_cell")
    cfg = db.get_detection_config(conn)
    cfg["thresholds"]["suspicious"] = 40   # unknown NCI (30) now below threshold
    db.set_detection_config(conn, cfg)
    after = pipeline.detect_run(conn, rid)
    assert before["observation_level"]["tp"] > 0 and after["observation_level"]["tp"] == 0
