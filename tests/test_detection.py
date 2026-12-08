"""Unit tests for the rules, classifier and engine."""
import config
from detection.classifier import classify, is_positive, validate_thresholds
from detection.engine import DetectionEngine
from simulator.legitimate import LegitimateNetwork


def legit_obs(**over):
    s = LegitimateNetwork().home_cells()[0]
    o = {"step": 0, "ue_id": "UE-001", "ue_x_km": s.x_km + 0.5, "ue_y_km": s.y_km, "event": "attach",
         "plmn": s.plmn, "nci": s.nci, "pci": s.pci, "tac": s.tac, "arfcn": s.arfcn,
         "rsrp_dbm": -85.0, "rsrq_db": -10.0, "sinr_db": 12.0, "reselection_priority": 5,
         "auth_result": "success", "cipher_alg": "NEA2", "integrity_alg": "NIA2", "identity_request": "none",
         "reject_cause": None, "redirect_rat": None, "emergency": 0, "dl_throughput_mbps": 300.0,
         "latency_ms": 12.0, "source_uid": "LEG-01", "label": 0}
    o.update(over)
    return o


def rules_fired(res):
    return {i["rule"] for i in res["indicators"]}


def test_clean_legitimate_observation_is_normal(registry, cfg):
    r = DetectionEngine(registry, cfg).analyze(legit_obs())
    assert r["score"] == 0 and r["classification"] == "Normal" and r["indicators"] == []


def test_unauthorized_plmn(registry, cfg):
    r = DetectionEngine(registry, cfg).analyze(legit_obs(plmn="001-99"))
    assert rules_fired(r) == {"plmn_unauthorized"}
    assert r["classification"] == "Suspicious"


def test_roaming_partner_plmn_is_accepted(registry, cfg):
    partner = [c for c in registry["cells"].values() if c["plmn"] == config.ROAMING_PLMN][0]
    o = legit_obs(plmn=partner["plmn"], nci=partner["nci"], pci=partner["pci"], tac=partner["tac"],
                  arfcn=partner["arfcn"], ue_x_km=partner["x_km"], ue_y_km=partner["y_km"] - 1, reselection_priority=4)
    assert DetectionEngine(registry, cfg).analyze(o)["classification"] == "Normal"


def test_unknown_cell_identity(registry, cfg):
    r = DetectionEngine(registry, cfg).analyze(legit_obs(nci=0x3F00000001))
    assert "cell_unknown" in rules_fired(r)


def test_cell_parameter_mismatch(registry, cfg):
    r = DetectionEngine(registry, cfg).analyze(legit_obs(pci=1))
    assert rules_fired(r) == {"cell_param_mismatch"}


def test_location_inconsistency(registry, cfg):
    o = legit_obs()
    o["ue_x_km"] += 8
    assert "location_inconsistent" in rules_fired(DetectionEngine(registry, cfg).analyze(o))


def test_auth_and_security_rules(registry, cfg):
    e = DetectionEngine(registry, cfg)
    assert "auth_mac_failure" in rules_fired(e.analyze(legit_obs(auth_result="mac_failure")))
    assert "auth_bypass" in rules_fired(e.analyze(legit_obs(auth_result="bypass_attempt")))
    r = e.analyze(legit_obs(cipher_alg="NEA0", integrity_alg="NIA0"))
    assert {"null_cipher", "null_integrity"} <= rules_fired(r)


def test_emergency_session_null_algorithms_are_valid(registry, cfg):
    r = DetectionEngine(registry, cfg).analyze(legit_obs(cipher_alg="NEA0", integrity_alg="NIA0", emergency=1,
                                                         auth_result="not_attempted"))
    assert r["classification"] == "Normal"


def test_identity_downgrade_reject_priority(registry, cfg):
    e = DetectionEngine(registry, cfg)
    assert "identity_cleartext" in rules_fired(e.analyze(legit_obs(identity_request="null_scheme_suci")))
    assert "redirect_legacy" in rules_fired(e.analyze(legit_obs(redirect_rat="GSM")))
    assert "reject_permanent" in rules_fired(e.analyze(legit_obs(reject_cause=7)))
    assert "reject_temporary" in rules_fired(e.analyze(legit_obs(reject_cause=15)))
    assert "reselection_priority" in rules_fired(e.analyze(legit_obs(reselection_priority=7)))


def test_no_single_indicator_is_high_risk(registry, cfg):
    """Even if a single weight is raised to 100, one indicator alone must not reach High Risk."""
    cfg["weights"]["auth_mac_failure"] = 100
    r = DetectionEngine(registry, cfg).analyze(legit_obs(auth_result="mac_failure"))
    assert r["score"] == 100 and r["n_categories"] == 1
    assert r["classification"] == "Suspicious"


def test_multiple_anomalies_high_risk(registry, cfg):
    r = DetectionEngine(registry, cfg).analyze(legit_obs(nci=0x3F00000001, auth_result="bypass_attempt",
                                                         cipher_alg="NEA0", integrity_alg="NIA0",
                                                         identity_request="null_scheme_suci", redirect_rat="GSM"))
    assert r["classification"] == "High Risk" and r["score"] == 100 and r["n_categories"] >= 4


def test_engine_ignores_ground_truth(registry, cfg):
    """Flipping the hidden ground-truth fields must not change any detector output."""
    e = DetectionEngine(registry, cfg)
    for over in ({}, {"auth_result": "mac_failure"}, {"plmn": "001-99"}):
        a = e.analyze(legit_obs(label=1, source_uid="RGE-01", **over))
        b = e.analyze(legit_obs(label=0, source_uid="LEG-01", **over))
        a.pop("exec_us"), b.pop("exec_us")
        assert a == b


def test_classifier_thresholds_configurable():
    t = {"suspicious": 25, "high_risk": 60, "min_categories_high_risk": 2, "min_ue_corroboration": 2}
    assert classify(24, 3, t) == "Normal"
    assert classify(25, 1, t) == "Suspicious"
    assert classify(60, 1, t) == "Suspicious"
    assert classify(60, 2, t) == "High Risk"
    t2 = dict(t, suspicious=10, high_risk=30, min_categories_high_risk=1)
    assert classify(30, 1, t2) == "High Risk"
    assert is_positive("Suspicious") and not is_positive("Suspicious", "high_risk")
    assert validate_thresholds(dict(t, suspicious=70)) != []


def test_cell_aggregation_requires_ue_corroboration(registry, cfg):
    e = DetectionEngine(registry, cfg)
    obs = [legit_obs(plmn="001-99", ue_id="UE-001", label=1)]
    cells = e.aggregate_cells(obs, [e.analyze(o) for o in obs])
    assert cells[0]["score"] == 17.5 and cells[0]["classification"] == "Normal"   # 35 * 1/2
    obs.append(legit_obs(plmn="001-99", ue_id="UE-002", label=1))
    cells = e.aggregate_cells(obs, [e.analyze(o) for o in obs])
    assert cells[0]["score"] == 35 and cells[0]["classification"] == "Suspicious"
