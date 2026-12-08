"""Flask REST API tests."""


def test_health_and_index(client):
    assert client.get("/api/health").json["data_source"] == "SIMULATED"
    page = client.get("/")
    assert page.status_code == 200 and b"Rogue Base Station" in page.data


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
