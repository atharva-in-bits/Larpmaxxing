"""Module 3 - UE Simulator.

Simulates mobile users that move through the service area, measure the cells
around them (cell discovery), select a serving cell, attempt registration and
report what they observed. Each report is an *observation record*; the
ground-truth label of the transmitting station is attached for evaluation
only and is stripped before the detection engine sees the record.
"""
import math

import config
from common import radio
from simulator.legitimate import legitimate_attach
from simulator.rogue import rogue_attach

PRIORITY_BIAS_DB = 3.0      # each reselection-priority step is worth ~3 dB when ranking cells
ATTACH_PROBABILITY = 0.5    # chance that a UE performs a registration in a step
NEIGHBOR_REPORT_PROB = 0.6  # chance that a UE reports its best neighbour (measurement report)


class UESimulator:
    def __init__(self, stations, rng, n_ues=30, steps=12, behavior=None, ue_placement="uniform"):
        self.stations = stations
        self.rng = rng
        self.steps = steps
        self.behavior = behavior or {}
        self.ues = []
        sites = [s for s in stations if s.kind == "legitimate"]
        for i in range(n_ues):
            if ue_placement == "near_sites" and i % 2 == 0:
                site = sites[i % len(sites)]
                x, y = site.x_km + rng.uniform(-0.15, 0.15), site.y_km + rng.uniform(-0.15, 0.15)
            else:
                x, y = rng.uniform(0, config.AREA_KM[0]), rng.uniform(0, config.AREA_KM[1])
            self.ues.append({"id": f"UE-{i + 1:03d}", "x": x, "y": y, "anchored": ue_placement == "near_sites" and i % 2 == 0})
        # persistent (slow) shadowing per UE/station pair
        self.shadow = {(u["id"], s.uid): rng.gauss(0, config.SHADOWING_STD_DB) for u in self.ues for s in stations}

    def _move(self, ue):
        if ue["anchored"]:
            return
        ang = self.rng.uniform(0, 2 * math.pi)
        step = self.rng.uniform(0.05, 0.35)
        ue["x"] = min(max(ue["x"] + step * math.cos(ang), 0.0), config.AREA_KM[0])
        ue["y"] = min(max(ue["y"] + step * math.sin(ang), 0.0), config.AREA_KM[1])

    def _measure(self, ue):
        meas = []
        for st in self.stations:
            d = radio.distance_km(ue["x"], ue["y"], st.x_km, st.y_km)
            rsrp = radio.expected_rsrp_dbm(st.tx_power_dbm, d) + self.shadow[(ue["id"], st.uid)] + self.rng.gauss(0, 1.5)
            if rsrp >= config.DETECTION_FLOOR_DBM:
                meas.append({"st": st, "rsrp": rsrp})
        total = sum(radio.dbm_to_mw(m["rsrp"]) for m in meas)
        noise = radio.dbm_to_mw(config.NOISE_FLOOR_DBM)
        for m in meas:
            s = radio.dbm_to_mw(m["rsrp"])
            interference = (total - s) * 0.5   # 50 % neighbour load
            m["sinr"] = radio.mw_to_dbm(s) - radio.mw_to_dbm(noise + interference)
            m["rsrq"] = max(-20.0, min(-3.0, -10.8 + m["sinr"] / 4.0))
        return meas

    def run(self):
        observations = []
        homes = (config.HOME_PLMN, config.ROAMING_PLMN)   # home + equivalent PLMN
        for step in range(self.steps):
            plans = []
            load = {}
            for ue in self.ues:
                self._move(ue)
                meas = self._measure(ue)
                if not meas:
                    continue
                candidates = [m for m in meas if m["st"].plmn in homes]
                serving = max(candidates, key=lambda m: m["rsrp"] + PRIORITY_BIAS_DB * m["st"].reselection_priority) if candidates else None
                others = [m for m in meas if m is not serving]
                neighbor = max(others, key=lambda m: m["rsrp"]) if others else None
                plans.append((ue, serving, neighbor))
                if serving:
                    load[serving["st"].uid] = load.get(serving["st"].uid, 0) + 1

            for ue, serving, neighbor in plans:
                if serving:
                    event = "attach" if self.rng.random() < ATTACH_PROBABILITY else "camp"
                    observations.append(self._observe(step, ue, serving, event, load))
                if neighbor and self.rng.random() < NEIGHBOR_REPORT_PROB:
                    observations.append(self._observe(step, ue, neighbor, "measurement", load))
        return observations

    def _observe(self, step, ue, m, event, load):
        st = m["st"]
        rec = {
            "step": step, "ue_id": ue["id"], "ue_x_km": round(ue["x"], 3), "ue_y_km": round(ue["y"], 3),
            "event": event, "plmn": st.plmn, "nci": st.nci, "pci": st.pci, "tac": st.tac, "arfcn": st.arfcn,
            "rsrp_dbm": round(m["rsrp"], 2), "rsrq_db": round(m["rsrq"], 2), "sinr_db": round(m["sinr"], 2),
            "reselection_priority": st.reselection_priority,
            "auth_result": "not_attempted", "cipher_alg": None, "integrity_alg": None,
            "identity_request": "none", "reject_cause": None, "redirect_rat": None, "emergency": 0,
            "dl_throughput_mbps": None, "latency_ms": None,
            "source_uid": st.uid, "label": st.label,
        }
        if event != "attach":
            return rec

        if st.kind == "legitimate":
            out = legitimate_attach(st, self.behavior, self.rng)
        else:
            out = rogue_attach(st, self.rng)
            if out.pop("passive", False):
                rec["event"] = "camp"
                return rec
        connected = out.pop("connected")
        rec.update(out)
        if connected:
            if st.kind == "legitimate":
                bw_mhz = 100.0
                rec["dl_throughput_mbps"] = round(bw_mhz * radio.spectral_efficiency(m["sinr"]) / max(1, load.get(st.uid, 1)), 2)
                rec["latency_ms"] = round(self.rng.uniform(8, 25), 1)
            else:
                # no operator core / backhaul behind a rogue cell
                rec["dl_throughput_mbps"] = round(self.rng.uniform(0.0, 1.0), 2)
                rec["latency_ms"] = round(self.rng.uniform(80, 250), 1)
        return rec
