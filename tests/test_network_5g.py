"""Tests for the backend 5G network architecture and live simulation API."""


def test_5g_core_and_connected_gnbs_start(client):
    r = client.post("/api/live/sim/start", json={"sim_id": "t1", "seed": 7})
    assert r.status_code == 200
    d = r.json
    assert d["sim_id"] == "t1"
    assert len(d["cells"]) == 14
    assert all(c["n2_state"] == "UP" and c["n3_state"] == "UP" for c in d["cells"])
    assert len(d["phones"]) == 10
    assert d["core"]["amf"]["connected_gnbs"] == 14
    assert d["core"]["upf"]["n3_tunnels_up"] == 14
    assert d["core"]["udm"]["subscribers"] == 10

    # Step forward so UEs attach to legitimate gNBs via 5G-AKA and establish PDU sessions
    for _ in range(15):
        d = client.post("/api/live/sim/step", json={"sim_id": "t1", "dt": 0.5}).json
    assert d["core"]["amf"]["registered_ues"] >= 8
    assert d["core"]["ausf"]["auth_success"] >= 8
    assert d["core"]["smf"]["active_pdu_sessions"] >= 8
    assert d["core"]["upf"]["total_packets"] > 0


def test_5g_imsi_catcher_detection_and_suci(client):
    client.post("/api/live/sim/start", json={"sim_id": "t_imsi", "seed": 11, "suci": True, "detect": True})
    for _ in range(6):
        client.post("/api/live/sim/step", json={"sim_id": "t_imsi", "dt": 0.5})

    f = client.post("/api/live/sim/fake", json={"sim_id": "t_imsi", "action": "launch", "attack": "imsi", "clone": True, "boost": 30}).json
    assert f["fake"]["attack"] == "imsi"
    assert f["fake"]["n2_state"] == "DISCONNECTED"

    for _ in range(25):
        d = client.post("/api/live/sim/step", json={"sim_id": "t_imsi", "dt": 0.5}).json

    assert len(d["stats"]["lured"]) >= 1
    assert len(d["stats"]["protectedId"]) >= 1
    assert len(d["stats"]["captured"]) == 0
    assert d["verdict"] and d["verdict"]["fakeFlagged"] is True
    assert d["core"]["amf"]["barred_cells"] >= 1


def test_5g_mitm_downgrade_dos_and_controls(client):
    # MITM relay
    client.post("/api/live/sim/start", json={"sim_id": "t_mitm", "seed": 5, "detect": False})
    client.post("/api/live/sim/fake", json={"sim_id": "t_mitm", "action": "launch", "attack": "mitm", "clone": False, "boost": 35})
    for _ in range(25):
        d = client.post("/api/live/sim/step", json={"sim_id": "t_mitm", "dt": 0.5}).json
    assert len(d["stats"]["intercepted"]) >= 1

    # Update fake position & power, then remove
    upd = client.post("/api/live/sim/fake", json={"sim_id": "t_mitm", "action": "update", "x": 3.5, "y": 4.2, "boost": 15, "moved": True}).json
    assert upd["fake"]["x"] == 3.5 and upd["fake"]["y"] == 4.2 and upd["fake"]["boost"] == 15
    rem = client.post("/api/live/sim/fake", json={"sim_id": "t_mitm", "action": "remove"}).json
    assert rem["fake"] is None

    # Downgrade with block2g off
    client.post("/api/live/sim/start", json={"sim_id": "t_2g", "seed": 3, "block2g": False, "suci": False, "detect": False})
    client.post("/api/live/sim/fake", json={"sim_id": "t_2g", "action": "launch", "attack": "downgrade", "boost": 35})
    for _ in range(25):
        d = client.post("/api/live/sim/step", json={"sim_id": "t_2g", "dt": 0.5}).json
    assert len(d["stats"]["downgraded"]) >= 1
    assert len(d["stats"]["captured"]) >= 1

    # DoS
    client.post("/api/live/sim/start", json={"sim_id": "t_dos", "seed": 9, "detect": False})
    client.post("/api/live/sim/fake", json={"sim_id": "t_dos", "action": "launch", "attack": "dos", "boost": 35})
    for _ in range(20):
        d = client.post("/api/live/sim/step", json={"sim_id": "t_dos", "dt": 0.5}).json
    assert len(d["stats"]["dos"]) >= 1


def test_5g_sim_api_validation_and_state(client):
    assert client.post("/api/live/sim/start", json={"seed": "bad"}).status_code == 400
    assert client.post("/api/live/sim/step", json={"dt": "bad"}).status_code == 400
    assert client.post("/api/live/sim/fake", json={"action": "explode"}).status_code == 400
    cfg = client.post("/api/live/sim/config", json={"suci": False, "block2g": False, "detect": False}).json
    assert cfg["defences"] == {"suci": False, "block2g": False, "detect": False}
    st = client.get("/api/live/sim/state").json
    assert len(st["cells"]) == 14 and len(st["phones"]) == 10
    assert "ue_contexts" in st["core"] and "n3_tunnels" in st["core"]
    for route in ("/architecture", "/5g-architecture"):
        page = client.get(route)
        assert page.status_code == 200 and b"5G SA Architecture" in page.data
