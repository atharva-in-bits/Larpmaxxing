"""Central configuration for the 5G Rogue Base Station Detection System.

Everything in DEFAULT_DETECTION_CONFIG can be changed at runtime from the
dashboard (stored in the SQLite `config` table); these values are only the
factory defaults.

ALL DATA IN THIS PROJECT IS SIMULATED. No radio hardware is used and no real
network is observed.
"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("RBS_DB_PATH", os.path.join(BASE_DIR, "database", "rbs_detection.db"))

# ---------------------------------------------------------------------------
# Simulated operator environment (ITU-T test PLMN 001-01 is used on purpose so
# that no real operator is imitated).
# ---------------------------------------------------------------------------
HOME_PLMN = "001-01"
HOME_OPERATOR = "SimTel (simulated home operator)"
ROAMING_PLMN = "001-02"
ROAMING_OPERATOR = "PartnerNet (simulated roaming partner)"

AREA_KM = (12.0, 9.0)          # simulated service area (width, height) in km
NETWORK_SEED = 42              # fixed seed -> the legitimate network is reproducible

# Radio model constants (3GPP TR 38.901 style macro path loss, simplified)
RS_TX_POWER_DBM = 24.0         # reference-signal power per resource element
DETECTION_FLOOR_DBM = -125.0   # a UE cannot decode cells weaker than this
SHADOWING_STD_DB = 6.0         # log-normal shadowing standard deviation
MAX_CELL_RANGE_KM = 4.5        # registered maximum service radius of a macro cell
NOISE_FLOOR_DBM = -100.0       # thermal noise + NF over a resource block (simplified)

# ---------------------------------------------------------------------------
# Detection engine defaults
# ---------------------------------------------------------------------------
DEFAULT_DETECTION_CONFIG = {
    "thresholds": {
        # anomaly score (0-100) at/above which an observation is Suspicious
        "suspicious": 25,
        # anomaly score at/above which an observation MAY be High Risk ...
        "high_risk": 60,
        # ... but only if at least this many *independent* indicator
        # categories fired. A single indicator is never treated as proof.
        "min_categories_high_risk": 2,
        # cell-level alerts require this many distinct UEs to corroborate
        "min_ue_corroboration": 2,
    },
    # Evaluation: which predicted classes count as a "positive" (alert raised)
    # "suspicious" -> Suspicious + High Risk are positives
    # "high_risk"  -> only High Risk is a positive
    "positive_class": "suspicious",
    # Rule weights (contribution to the anomaly score when the rule fires)
    "weights": {
        "plmn_unauthorized": 35,
        "cell_unknown": 30,
        "cell_plmn_mismatch": 25,
        "cell_param_mismatch": 20,
        "location_inconsistent": 20,
        "rsrp_excess": 10,
        "auth_mac_failure": 35,
        "auth_bypass": 30,
        "auth_sync_failure": 8,
        "null_integrity": 30,
        "null_cipher": 15,
        "identity_cleartext": 25,
        "redirect_legacy": 20,
        "redirect_lte": 5,
        "reject_permanent": 25,
        "reject_temporary": 10,
        "reselection_priority": 10,
    },
    "params": {
        "rsrp_margin_db": 20.0,        # observed RSRP above model by this much -> anomaly (~3.3 sigma of shadowing)
        "location_tolerance": 0.0,     # extra fraction of max range tolerated
        "max_network_priority": 5,     # highest cell-reselection priority the operator uses
    },
}

# Operator security policy (simulated). NEA0/NIA0 = null algorithms.
ALLOWED_CIPHER_ALGS = ["NEA1", "NEA2", "NEA3"]
ALLOWED_INTEGRITY_ALGS = ["NIA1", "NIA2", "NIA3"]

# 5GMM reject causes (TS 24.501). Permanent causes make a UE consider its USIM
# invalid / stop trying -> classic rogue-cell denial-of-service.
PERMANENT_REJECT_CAUSES = {3: "Illegal UE", 6: "Illegal ME", 7: "5GS services not allowed"}
TEMPORARY_REJECT_CAUSES = {11: "PLMN not allowed", 12: "Tracking area not allowed",
                           13: "Roaming not allowed in this TA", 15: "No suitable cells in TA"}
