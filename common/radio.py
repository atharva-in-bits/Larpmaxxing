"""Simplified radio propagation model shared by the simulator and the detector.

Path loss follows the classic macro-cell form PL = 128.1 + 37.6*log10(d_km)
(3GPP TR 36.814 / 38.901 UMa-like). It is a deterministic *expected* value;
the UE simulator adds log-normal shadowing on top of it.
"""
import math

MIN_DISTANCE_KM = 0.035


def distance_km(x1, y1, x2, y2):
    return math.hypot(x1 - x2, y1 - y2)


def path_loss_db(d_km):
    return 128.1 + 37.6 * math.log10(max(d_km, MIN_DISTANCE_KM))


def expected_rsrp_dbm(tx_power_dbm, d_km):
    return tx_power_dbm - path_loss_db(d_km)


def dbm_to_mw(dbm):
    return 10 ** (dbm / 10.0)


def mw_to_dbm(mw):
    return 10 * math.log10(max(mw, 1e-30))


def spectral_efficiency(sinr_db):
    """Shannon capacity with a 0.75 implementation factor, capped at 256-QAM (~7.4 b/s/Hz)."""
    return min(math.log2(1 + 10 ** (sinr_db / 10.0)) * 0.75, 7.4)
