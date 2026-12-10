"""Flask REST API tests."""


def test_health_and_index(client):
    assert client.get("/api/health").json["data_source"] == "SIMULATED"
    page = client.get("/")
    assert page.status_code == 200 and b"Fake Base Station Lab" in page.data
    for route in ("/analysis", "/analysis.html"):
        page = client.get(route)
        assert page.status_code == 200 and b"Rogue Base Station" in page.data


def _live_report(client, ue, **extra):
    cell = client.get("/api/registry").json["cells"][0]
    rec = {"step": 1, "ue_id": ue, "ue_x_km": cell["x_km"] + 0.5, "ue_y_km": cell["y_km"], "event": "attach",
           "plmn": cell["plmn"], "nci": cell["nci"], "pci": cell["pci"], "tac": cell["tac"], "arfcn": cell["arfcn"],
           "rsrp_dbm": -90.0, "reselection_priority": 5}
    rec.update(extra)
    return rec


def test_live_analyze(client):
    normal = [_live_report(client, f"P{i}", auth_result="success", cipher_alg="NEA2", integrity_alg="NIA2") for i in range(3)]
    r = client.post("/api/live/analyze", json={"observations": normal})
    assert r.status_code == 200
    assert all(c["classification"] == "Normal" for c in r.json["cells"])

    # a cloned cell that fails authentication and asks for identities in clear, seen by two phones
    fake = [_live_report(client, f"P{i}", identity_request="supi_cleartext", auth_result="mac_failure") for i in range(2)]
    r = client.post("/api/live/analyze", json={"observations": normal + fake})
    cell = r.json["cells"][0]
    assert cell["classification"] == "High Risk" and "label" not in cell
    assert {"auth_mac_failure", "identity_cleartext"} <= {i["rule"] for i in cell["indicators"]}

    # the same evidence from only one phone is not enough for High Risk
    r = client.post("/api/live/analyze", json={"observations": normal + fake[:1]})
    assert r.json["cells"][0]["classification"] != "High Risk"

    assert client.post("/api/live/analyze", json={"observations": "x"}).status_code == 400
    assert client.post("/api/live/analyze", json={"observations": [{"ue_id": "P1"}]}).status_code == 400


def test_live_analyze_rejects_non_numeric_values(client):
    for field, bad in (("rsrp_dbm", "strong"), ("nci", "abc"), ("ue_x_km", [1])):
        r = client.post("/api/live/analyze", json={"observations": [_live_report(client, "P1", **{field: bad})]})
        assert r.status_code == 400 and "non-numeric" in r.json["error"]


def test_scenarios_and_registry(client):
    sc = client.get("/api/scenarios").json
    assert len(sc) == 7
    reg = client.get("/api/registry").json
    assert len(reg["cells"]) == 14 and {p["role"] for p in reg["plmns"]} == {"home", "roaming"}


def test_run_and_query_endpoints(client):
    r = client.post("/api/scenarios/multiple_anomalies/run", json={})
    assert r.status_code == 201
    rid = r.json["id"]
    s = client.get(f"/api/summary?run_id={rid}").json
    assert s["total_base_stations"] == 15 and s["high_risk_alerts"] == 1
    assert len(client.get(f"/api/stations?run_id={rid}").json) == 15
    alerts = client.get(f"/api/alerts?run_id={rid}").json
    assert alerts[0]["severity"] == "High Risk" and alerts[0]["indicators"]
    ack = client.post(f"/api/alerts/{alerts[0]['id']}/ack").json
    assert ack["acknowledged"] == 1
    obs = client.get(f"/api/observations?run_id={rid}&classification=High%20Risk&limit=5").json
    assert 0 < len(obs) <= 5 and all(o["classification"] == "High Risk" for o in obs)
    ch = client.get(f"/api/charts?run_id={rid}").json
    assert sum(ch["classification_counts"].values()) == s["observations"]
    assert ch["map"]["stations"] and ch["timeline"]
    csv = client.get(f"/api/runs/{rid}/export.csv")
    assert csv.status_code == 200 and csv.data.startswith(b"# SIMULATED DATA")


def test_run_with_custom_seed_and_errors(client):
    assert client.post("/api/scenarios/normal_network/run", json={"seed": 5}).json["seed"] == 5
    assert client.post("/api/scenarios/nope/run", json={}).status_code == 404
    assert client.post("/api/scenarios/normal_network/run", json={"seed": "abc"}).status_code == 400
    assert client.get("/api/runs/9999").status_code == 404


def test_run_all_evaluation_history_reset(client):
    r = client.post("/api/run-all")
    assert r.status_code == 201 and len(r.json["runs"]) == 7
    ev = client.get("/api/evaluation").json
    assert len(ev["scenarios"]) == 7 and ev["overall_observation_level"]["total"] > 0
    assert len(client.get("/api/runs").json) == 7
    client.post("/api/reset")
    assert client.get("/api/runs").json == []
    assert client.get("/api/summary").json["run"] is None


def test_config_update_validation_and_reevaluation(client):
    client.post("/api/scenarios/unknown_cell/run", json={})
    bad = client.put("/api/config", json={"thresholds": {"suspicious": 80, "high_risk": 60}})
    assert bad.status_code == 400
    ok = client.put("/api/config", json={"thresholds": {"suspicious": 40}})
    assert ok.status_code == 200 and ok.json["re_evaluated_runs"]
    assert client.get("/api/config").json["thresholds"]["suspicious"] == 40
    assert client.get("/api/summary").json["suspicious_cells"] == 0
    client.put("/api/config", json={"reset": True})
    assert client.get("/api/config").json["thresholds"]["suspicious"] == 25
    assert client.get("/api/summary").json["suspicious_cells"] == 1


def test_live_analyze_flags_a_made_up_cell_id(client):
    # a fake cell that does not copy a real one: unknown NCI, seen by two phones
    fake = [_live_report(client, f"P{i}", nci=0x3ABCD * 16384 + 9, identity_request="supi_cleartext",
                         auth_result="mac_failure") for i in range(2)]
    cell = client.post("/api/live/analyze", json={"observations": fake}).json["cells"][0]
    assert cell["classification"] == "High Risk"
    assert "cell_unknown" in {i["rule"] for i in cell["indicators"]}


def test_live_analyze_empty_and_oversized_requests(client):
    r = client.post("/api/live/analyze", json={"observations": []})
    assert r.status_code == 200 and r.json["cells"] == [] and r.json["results"] == []
    too_many = [_live_report(client, "P1")] * 2001
    assert client.post("/api/live/analyze", json={"observations": too_many}).status_code == 400
    assert client.post("/api/live/analyze", data="not json", content_type="text/plain").status_code == 400
