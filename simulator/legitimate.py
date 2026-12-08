"""Module 1 - Legitimate Base Station Simulator.

Builds the authorized (operator-owned) gNB deployment: a 4 x 3 grid of home
network cells plus two roaming-partner cells. The same deployment is exported
as the *authorized registry* that the detection engine trusts.
"""
import random

import config
from simulator.models import BaseStation, make_nci

HOME_TACS = [0x0101, 0x0102, 0x0103, 0x0104]   # one tracking area per grid column
N78_ARFCNS = [627264, 630000]                  # n78 (3.3-3.8 GHz) carriers
PARTNER_ARFCN = 643334


class LegitimateNetwork:
    """Deterministic legitimate deployment (seeded so the registry is stable)."""

    def __init__(self, seed=config.NETWORK_SEED):
        rng = random.Random(seed)
        pcis = rng.sample(range(0, 1008), 20)
        self.stations = []
        idx = 0
        cols, rows, spacing = 4, 3, 3.0
        for r in range(rows):
            for c in range(cols):
                gnb_id = 0x1A2B0 + idx
                self.stations.append(BaseStation(
                    uid=f"LEG-{idx + 1:02d}",
                    name=f"SimTel gNB-{idx + 1:02d}",
                    kind="legitimate",
                    plmn=config.HOME_PLMN,
                    gnb_id=gnb_id,
                    nci=make_nci(gnb_id, 1),
                    pci=pcis[idx],
                    tac=HOME_TACS[c],
                    arfcn=N78_ARFCNS[(r + c) % 2],
                    band="n78",
                    x_km=round(1.5 + c * spacing + rng.uniform(-0.3, 0.3), 3),
                    y_km=round(1.5 + r * spacing + rng.uniform(-0.3, 0.3), 3),
                    tx_power_dbm=config.RS_TX_POWER_DBM,
                    cipher_alg="NEA2",
                    integrity_alg="NIA2",
                    reselection_priority=5,
                ))
                idx += 1
        # Roaming partner cells at the edge of the area
        for j, (x, y) in enumerate([(11.6, 8.6), (0.4, 8.7)]):
            gnb_id = 0x2C000 + j
            self.stations.append(BaseStation(
                uid=f"PTN-{j + 1:02d}",
                name=f"PartnerNet gNB-{j + 1:02d}",
                kind="legitimate",
                plmn=config.ROAMING_PLMN,
                gnb_id=gnb_id,
                nci=make_nci(gnb_id, 1),
                pci=pcis[12 + j],
                tac=0x0201,
                arfcn=PARTNER_ARFCN,
                band="n78",
                x_km=x, y_km=y,
                tx_power_dbm=config.RS_TX_POWER_DBM,
                cipher_alg="NEA1",
                integrity_alg="NIA2",
                reselection_priority=4,
            ))

    # -- exports -------------------------------------------------------
    def home_cells(self):
        return [s for s in self.stations if s.plmn == config.HOME_PLMN]

    def authorized_plmns(self):
        return [
            {"plmn": config.HOME_PLMN, "operator": config.HOME_OPERATOR, "role": "home"},
            {"plmn": config.ROAMING_PLMN, "operator": config.ROAMING_OPERATOR, "role": "roaming"},
        ]

    def registry_records(self):
        """Records for the authorized-cell registry (what the operator knows)."""
        return [{
            "nci": s.nci, "plmn": s.plmn, "gnb_id": s.gnb_id, "name": s.name, "pci": s.pci,
            "tac": s.tac, "arfcn": s.arfcn, "band": s.band, "x_km": s.x_km, "y_km": s.y_km,
            "tx_power_dbm": s.tx_power_dbm, "max_range_km": config.MAX_CELL_RANGE_KM,
            "reselection_priority": s.reselection_priority,
        } for s in self.stations]

    def fresh_stations(self):
        """Independent copies so a scenario can modify them without touching the registry."""
        return [BaseStation(**s.to_dict()) for s in self.stations]


def legitimate_attach(station, behavior, rng):
    """Simulate the NAS/RRC outcome of a UE registering on a legitimate gNB.

    `behavior` holds rates of rare-but-legitimate events (noise):
      sync_failure_rate   - SQN resynchronisation (USIM/HSS counters out of sync)
      mac_failure_rate    - corrupted credentials etc. (very rare)
      suci_identity_rate  - network asks for SUCI (concealed) identity
      lte_fallback_rate   - EPS fallback / redirect to LTE (e.g. voice)
      emergency_rate      - unauthenticated emergency session (NIA0 permitted)
    """
    out = {"auth_result": "success", "cipher_alg": station.cipher_alg,
           "integrity_alg": station.integrity_alg, "identity_request": "none",
           "reject_cause": None, "redirect_rat": None, "emergency": 0, "connected": True}

    if rng.random() < behavior.get("emergency_rate", 0.0):
        # TS 33.501 permits NULL algorithms for unauthenticated emergency sessions
        out.update(auth_result="not_attempted", cipher_alg="NEA0", integrity_alg="NIA0", emergency=1)
        return out

    if rng.random() < behavior.get("suci_identity_rate", 0.03):
        out["identity_request"] = "suci"

    r = rng.random()
    mac = behavior.get("mac_failure_rate", 0.0)
    sync = behavior.get("sync_failure_rate", 0.015)
    if r < mac:
        out.update(auth_result="mac_failure", cipher_alg=None, integrity_alg=None, connected=False)
        return out
    if r < mac + sync:
        out["auth_result"] = "sync_failure"   # followed by a successful re-authentication

    if rng.random() < behavior.get("lte_fallback_rate", 0.01):
        out["redirect_rat"] = "LTE"
    return out
