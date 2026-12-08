"""Module 2 - Rogue Base Station Simulator (SOFTWARE ONLY).

Produces *records* describing an unauthorized gNB and the protocol outcomes a
UE would observe when it meets one. Nothing here generates radio signals,
interacts with real devices or networks, or implements any attack technique;
it only emits labelled data for testing the detector.

Each profile reflects a threat behaviour from the 5G false-base-station threat
model (3GPP TS 33.501 / TR 33.809): spoofed identity, unexpected PLMN, failing
authentication (rogue cannot compute a valid AUTN without the subscriber key),
null security, identity solicitation, reject-cause DoS and RAT downgrade.
"""
import config
from simulator.models import BaseStation, make_nci

ROGUE_PROFILES = {
    "unknown_cell": {
        "title": "Unknown cell identity (home PLMN broadcast, unregistered NCI)",
        "plmn": "home", "identity": "unknown", "tx_boost_db": 0, "priority": 5,
        "auth": "passive", "cipher": "NEA2", "integrity": "NIA2",
        "identity_request": "none", "reject_cause": None, "redirect_rat": None,
    },
    "unexpected_plmn": {
        "title": "Unexpected PLMN broadcast",
        "plmn": "001-99", "identity": "unknown", "tx_boost_db": 0, "priority": 5,
        "auth": "passive", "cipher": "NEA2", "integrity": "NIA2",
        "identity_request": "none", "reject_cause": None, "redirect_rat": None,
    },
    "auth_failure_clone": {
        "title": "Co-located clone of a legitimate cell; authentication fails",
        "plmn": "home", "identity": "clone_colocated", "tx_boost_db": 6, "priority": 5,
        "auth": "mac_failure", "cipher": "NEA2", "integrity": "NIA2",
        "identity_request": "none", "reject_cause": None, "redirect_rat": None,
    },
    "multi_anomaly": {
        "title": "Multiple simultaneous anomalies (full false-base-station behaviour)",
        "plmn": "home", "identity": "unknown", "tx_boost_db": 15, "priority": 7,
        "auth": "bypass", "cipher": "NEA0", "integrity": "NIA0",
        "identity_request": "null_scheme_suci", "reject_cause": None, "redirect_rat": "GSM",
    },
    "clone_remote": {
        "title": "Clone of a legitimate cell far from its registered site",
        "plmn": "home", "identity": "clone_remote", "tx_boost_db": 18, "priority": 6,
        "auth": "mac_failure", "cipher": "NEA2", "integrity": "NIA2",
        "identity_request": "none", "reject_cause": None, "redirect_rat": None,
    },
    "downgrade_attack": {
        "title": "Reject + redirect to legacy RAT (downgrade)",
        "plmn": "home", "identity": "unknown", "tx_boost_db": 10, "priority": 6,
        "auth": "reject", "cipher": "NEA2", "integrity": "NIA2",
        "identity_request": "none", "reject_cause": 15, "redirect_rat": "GSM",
    },
    "dos_reject": {
        "title": "Registration reject with permanent cause (DoS)",
        "plmn": "home", "identity": "unknown", "tx_boost_db": 8, "priority": 5,
        "auth": "reject", "cipher": "NEA2", "integrity": "NIA2",
        "identity_request": "none", "reject_cause": 7, "redirect_rat": None,
    },
    "identity_catcher": {
        "title": "Solicits cleartext (null-scheme) identity",
        "plmn": "home", "identity": "unknown", "tx_boost_db": 12, "priority": 6,
        "auth": "mac_failure", "cipher": "NEA2", "integrity": "NIA2",
        "identity_request": "null_scheme_suci", "reject_cause": None, "redirect_rat": None,
    },
}


def build_rogue(profile_key, index, network, rng, x=None, y=None, clone_of=None):
    """Create a software-only rogue base station record."""
    p = ROGUE_PROFILES[profile_key]
    home = network.home_cells()
    plmn = config.HOME_PLMN if p["plmn"] == "home" else p["plmn"]
    known_ncis = {s.nci for s in network.stations}

    if p["identity"].startswith("clone"):
        target = home[clone_of if clone_of is not None else rng.randrange(len(home))]
        gnb_id, nci, pci, tac, arfcn = target.gnb_id, target.nci, target.pci, target.tac, target.arfcn
        if p["identity"] == "clone_colocated":
            x, y = target.x_km + 0.35, target.y_km + 0.25
        elif x is None:
            # place at least 7 km from the original site
            for _ in range(200):
                x, y = rng.uniform(0.5, config.AREA_KM[0] - 0.5), rng.uniform(0.5, config.AREA_KM[1] - 0.5)
                if ((x - target.x_km) ** 2 + (y - target.y_km) ** 2) ** 0.5 >= 7.0:
                    break
        cloned = target.uid
    else:
        while True:
            gnb_id = 0x3F000 + rng.randrange(0, 4000)
            nci = make_nci(gnb_id, rng.randrange(1, 4))
            if nci not in known_ncis:
                break
        pci = rng.randrange(0, 1008)
        tac = rng.choice([s.tac for s in home])     # plausible TAC copied from the area
        arfcn = rng.choice([s.arfcn for s in home])
        if x is None:
            x, y = rng.uniform(1, config.AREA_KM[0] - 1), rng.uniform(1, config.AREA_KM[1] - 1)
        cloned = None

    profile = dict(p, key=profile_key, cloned_from=cloned)
    return BaseStation(
        uid=f"RGE-{index + 1:02d}",
        name=f"Rogue #{index + 1} ({profile_key})",
        kind="rogue", plmn=plmn, gnb_id=gnb_id, nci=nci, pci=pci, tac=tac, arfcn=arfcn,
        band="n78", x_km=round(x, 3), y_km=round(y, 3),
        tx_power_dbm=config.RS_TX_POWER_DBM + p["tx_boost_db"],
        cipher_alg=p["cipher"], integrity_alg=p["integrity"],
        reselection_priority=p["priority"], profile=profile, label=1,
    )


def rogue_attach(station, rng):
    """Protocol outcome a UE would *observe* when trying to register on the rogue cell."""
    p = station.profile
    out = {"auth_result": "not_attempted", "cipher_alg": None, "integrity_alg": None,
           "identity_request": p["identity_request"], "reject_cause": None,
           "redirect_rat": p["redirect_rat"], "emergency": 0, "connected": False}
    if p["auth"] == "passive":
        # cell is only broadcasting; UE camps but no registration completes
        out.update(identity_request="none", redirect_rat=None, passive=True)
    elif p["auth"] == "mac_failure":
        # the rogue cannot derive a valid AUTN -> the UE's USIM rejects it
        out["auth_result"] = "mac_failure"
    elif p["auth"] == "bypass":
        # Security Mode Command sent without a preceding authentication
        out.update(auth_result="bypass_attempt", cipher_alg=station.cipher_alg,
                   integrity_alg=station.integrity_alg, connected=True)
    elif p["auth"] == "reject":
        out["reject_cause"] = p["reject_cause"]
    return out
