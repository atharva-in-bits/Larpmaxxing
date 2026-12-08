"""Test scenarios (labelled datasets) and the scenario builder."""
import random

from simulator.legitimate import LegitimateNetwork
from simulator.rogue import build_rogue
from simulator.ue import UESimulator

SCENARIOS = {
    "normal_network": {
        "name": "1. Normal legitimate network",
        "description": "Only authorized SimTel and PartnerNet cells. Includes ordinary noise "
                       "(1.5% SQN re-sync, 1% LTE fallback, log-normal shadowing).",
        "expected": "No rogue cells; ideally zero alerts.",
        "seed": 101, "ues": 30, "steps": 12, "rogues": [], "behavior": {},
    },
    "unknown_cell": {
        "name": "2. Unknown cell identity",
        "description": "A cell broadcasts the home PLMN 001-01 with an NR Cell Identity that is not "
                       "in the authorized registry. It only broadcasts (no registration completes).",
        "expected": "Single indicator (unknown NCI) -> Suspicious, never High Risk on its own.",
        "seed": 102, "ues": 30, "steps": 12, "behavior": {},
        "rogues": [{"profile": "unknown_cell", "x": 6.2, "y": 4.4}],
    },
    "unexpected_plmn": {
        "name": "3. Unexpected PLMN",
        "description": "A cell broadcasts PLMN 001-99, which is neither the home nor a roaming-partner "
                       "PLMN. The legitimate roaming partner 001-02 is present as a control.",
        "expected": "001-99 cell -> Suspicious; roaming partner 001-02 -> Normal.",
        "seed": 103, "ues": 30, "steps": 12, "behavior": {},
        "rogues": [{"profile": "unexpected_plmn", "x": 4.6, "y": 3.2}],
    },
    "auth_failure": {
        "name": "4. Authentication failure",
        "description": "A co-located clone copies a legitimate cell's PLMN/NCI/PCI/TAC exactly. "
                       "UEs that register on it see 5G-AKA MAC failures (the rogue cannot produce "
                       "a valid AUTN). Its broadcast is otherwise indistinguishable.",
        "expected": "Attach observations -> Suspicious (auth failure only). Pure measurements of the "
                    "clone cannot be distinguished (expected false negatives).",
        "seed": 104, "ues": 30, "steps": 12, "behavior": {},
        "rogues": [{"profile": "auth_failure_clone", "clone_of": 5}],
    },
    "multiple_anomalies": {
        "name": "5. Multiple simultaneous anomalies",
        "description": "Unknown NCI, +15 dB power, max reselection priority, Security Mode Command "
                       "without authentication, NEA0/NIA0, null-scheme identity request, GSM redirect.",
        "expected": "High Risk (several independent indicator categories).",
        "seed": 105, "ues": 30, "steps": 12, "behavior": {},
        "rogues": [{"profile": "multi_anomaly", "x": 7.5, "y": 5.8}],
    },
    "false_positive_test": {
        "name": "6. False-positive test (unusual but valid)",
        "description": "Legitimate cells only, with unusual-but-valid events: 15% SQN re-sync, 8% EPS "
                       "fallback to LTE, 5% unauthenticated emergency sessions with NIA0, SUCI "
                       "identity requests, UEs parked next to antennas (very strong RSRP), roaming-"
                       "partner cells, and one cell whose PCI was re-planned but the registry is stale.",
        "expected": "All Normal; any alert here is a false positive.",
        "seed": 106, "ues": 30, "steps": 12, "rogues": [],
        "behavior": {"sync_failure_rate": 0.15, "lte_fallback_rate": 0.08,
                     "emergency_rate": 0.05, "suci_identity_rate": 0.2},
        "ue_placement": "near_sites",
        "stale_registry": {"cell_index": 3, "new_pci": 999},
    },
    "mixed_evaluation": {
        "name": "7. Mixed labelled evaluation set",
        "description": "Larger labelled dataset: 14 legitimate cells (with rare legitimate MAC "
                       "failures as noise) and 5 rogue cells of different profiles at random sites.",
        "expected": "Used for the headline detection metrics.",
        "seed": 107, "ues": 50, "steps": 15,
        "behavior": {"mac_failure_rate": 0.004, "sync_failure_rate": 0.02, "lte_fallback_rate": 0.02},
        "rogues": [{"profile": "clone_remote", "clone_of": 2}, {"profile": "downgrade_attack"},
                   {"profile": "dos_reject"}, {"profile": "identity_catcher"},
                   {"profile": "auth_failure_clone", "clone_of": 9}],
    },
}


def build_scenario(key, seed=None):
    """Return (stations, observations, seed) for a scenario."""
    sc = SCENARIOS[key]
    seed = sc["seed"] if seed is None else seed
    rng = random.Random(seed)
    network = LegitimateNetwork()
    stations = network.fresh_stations()

    if sc.get("stale_registry"):
        st = stations[sc["stale_registry"]["cell_index"]]
        st.pci = sc["stale_registry"]["new_pci"]   # real network changed, registry did not
        st.profile = {"note": "PCI re-planned; registry not yet updated"}

    for i, r in enumerate(sc["rogues"]):
        stations.append(build_rogue(r["profile"], i, network, rng, x=r.get("x"), y=r.get("y"),
                                    clone_of=r.get("clone_of")))

    ue_sim = UESimulator(stations, rng, n_ues=sc["ues"], steps=sc["steps"],
                         behavior=sc["behavior"], ue_placement=sc.get("ue_placement", "uniform"))
    return stations, ue_sim.run(), seed
