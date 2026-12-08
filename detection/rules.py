"""Module 4 - Rule-based anomaly indicators.

Every rule inspects ONE observation (plus the authorized registry) and returns
zero or more *indicators*. An indicator carries:
    rule      - machine id (also the key of its weight in the config)
    category  - the independent evidence family it belongs to
    weight    - contribution to the anomaly score
    detail    - human-readable explanation

Categories matter: the classifier only allows "High Risk" when indicators from
at least `min_categories_high_risk` DIFFERENT categories agree, so no single
indicator (however strong) is treated as proof of a rogue base station.
"""
import config
from common import radio


def _ind(rule, category, cfg, detail):
    return {"rule": rule, "category": category, "weight": cfg["weights"][rule], "detail": detail}


def rule_plmn(obs, registry, cfg):
    """R1 - PLMN identity verification."""
    if obs["plmn"] not in registry["plmns"]:
        return [_ind("plmn_unauthorized", "plmn", cfg,
                     f"PLMN {obs['plmn']} is not the home PLMN or an authorized roaming partner")]
    return []


def rule_cell_identity(obs, registry, cfg):
    """R2 - Cell identity verification against the authorized registry."""
    if obs["plmn"] not in registry["plmns"]:
        return []   # identity of a foreign PLMN cannot be verified; covered by R1
    cell = registry["cells"].get((obs["plmn"], obs["nci"]))
    if cell is None:
        other = [k for k in registry["cells"] if k[1] == obs["nci"]]
        if other:
            return [_ind("cell_plmn_mismatch", "cell_identity", cfg,
                         f"NCI {obs['nci']:#x} is registered under PLMN {other[0][0]}, observed with {obs['plmn']}")]
        return [_ind("cell_unknown", "cell_identity", cfg,
                     f"NCI {obs['nci']:#x} is not in the authorized cell registry")]
    diffs = [f"{f.upper()} {obs[f]} (registered {cell[f]})" for f in ("pci", "tac", "arfcn") if obs[f] != cell[f]]
    if diffs:
        return [_ind("cell_param_mismatch", "cell_identity", cfg,
                     "Registered NCI with mismatching parameters: " + ", ".join(diffs))]
    return []


def rule_location(obs, registry, cfg):
    """R3 - Location consistency: a registered cell heard far beyond its service radius."""
    cell = registry["cells"].get((obs["plmn"], obs["nci"]))
    if cell is None:
        return []
    d = radio.distance_km(obs["ue_x_km"], obs["ue_y_km"], cell["x_km"], cell["y_km"])
    limit = cell["max_range_km"] * (1 + cfg["params"]["location_tolerance"])
    if d > limit:
        return [_ind("location_inconsistent", "location", cfg,
                     f"Cell heard {d:.1f} km from its registered site (max {limit:.1f} km)")]
    return []


def rule_radio(obs, registry, cfg):
    """R4 - Received power far above what the registered site could produce (weak indicator)."""
    cell = registry["cells"].get((obs["plmn"], obs["nci"]))
    if cell is None:
        return []
    d = radio.distance_km(obs["ue_x_km"], obs["ue_y_km"], cell["x_km"], cell["y_km"])
    excess = obs["rsrp_dbm"] - radio.expected_rsrp_dbm(cell["tx_power_dbm"], d)
    if excess > cfg["params"]["rsrp_margin_db"]:
        return [_ind("rsrp_excess", "radio", cfg,
                     f"RSRP {obs['rsrp_dbm']:.1f} dBm is {excess:.1f} dB above the propagation model")]
    return []


def rule_authentication(obs, registry, cfg):
    """R5 - Simulated 5G-AKA outcome."""
    a = obs["auth_result"]
    if a == "mac_failure":
        return [_ind("auth_mac_failure", "authentication", cfg,
                     "UE rejected network authentication (AUTN MAC failure): network could not prove knowledge of K")]
    if a == "bypass_attempt":
        return [_ind("auth_bypass", "authentication", cfg,
                     "Security Mode Command / service offered without prior authentication")]
    if a == "sync_failure":
        return [_ind("auth_sync_failure", "authentication", cfg,
                     "SQN synchronisation failure (common in legitimate networks; weak indicator)")]
    return []


def rule_security_config(obs, registry, cfg):
    """R6 - Security configuration validation (null algorithms outside emergency sessions)."""
    out = []
    if obs.get("emergency"):
        return out   # TS 33.501 allows NEA0/NIA0 for unauthenticated emergency sessions
    if obs["integrity_alg"] == "NIA0":
        out.append(_ind("null_integrity", "security_config", cfg,
                        "Null integrity protection (NIA0) selected for a non-emergency session"))
    if obs["cipher_alg"] == "NEA0":
        out.append(_ind("null_cipher", "security_config", cfg,
                        "Null ciphering (NEA0) selected, contrary to operator policy"))
    return out


def rule_identity_privacy(obs, registry, cfg):
    """R7 - Identity solicitation that would expose the permanent identifier."""
    if obs["identity_request"] in ("null_scheme_suci", "supi_cleartext"):
        return [_ind("identity_cleartext", "identity_privacy", cfg,
                     "Network requested identity with null protection scheme (SUPI in clear)")]
    return []


def rule_downgrade(obs, registry, cfg):
    """R8 - Redirection to an older radio access technology."""
    rat = obs.get("redirect_rat")
    if rat in ("GSM", "UMTS"):
        return [_ind("redirect_legacy", "downgrade", cfg, f"Redirected to legacy RAT {rat} (weaker security)")]
    if rat == "LTE":
        return [_ind("redirect_lte", "downgrade", cfg, "Redirected to LTE (often legitimate EPS fallback)")]
    return []


def rule_reject(obs, registry, cfg):
    """R9 - Registration reject causes typically abused for denial of service."""
    c = obs.get("reject_cause")
    if c in config.PERMANENT_REJECT_CAUSES:
        return [_ind("reject_permanent", "reject", cfg,
                     f"Registration reject #{c} '{config.PERMANENT_REJECT_CAUSES[c]}' (UE may bar its USIM)")]
    if c in config.TEMPORARY_REJECT_CAUSES:
        return [_ind("reject_temporary", "reject", cfg,
                     f"Registration reject #{c} '{config.TEMPORARY_REJECT_CAUSES[c]}'")]
    return []


def rule_broadcast(obs, registry, cfg):
    """R10 - Broadcast parameters engineered to attract UEs (cell reselection priority)."""
    cell = registry["cells"].get((obs["plmn"], obs["nci"]))
    expected = cell["reselection_priority"] if cell else cfg["params"]["max_network_priority"]
    if obs["reselection_priority"] > max(expected, 0) and obs["reselection_priority"] > cfg["params"]["max_network_priority"]:
        return [_ind("reselection_priority", "broadcast_config", cfg,
                     f"Cell reselection priority {obs['reselection_priority']} exceeds network maximum "
                     f"{cfg['params']['max_network_priority']}")]
    return []


RULES = [rule_plmn, rule_cell_identity, rule_location, rule_radio, rule_authentication,
         rule_security_config, rule_identity_privacy, rule_downgrade, rule_reject, rule_broadcast]

CATEGORY_LABELS = {
    "plmn": "PLMN verification", "cell_identity": "Cell identity", "location": "Location consistency",
    "radio": "Radio anomaly", "authentication": "Authentication", "security_config": "Security config",
    "identity_privacy": "Identity privacy", "downgrade": "RAT downgrade", "reject": "Reject cause",
    "broadcast_config": "Broadcast config",
}
