"""SQLite persistence layer."""
import json
import os
import sqlite3
from contextlib import contextmanager

import config

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")


def connect(db_path=None):
    conn = sqlite3.connect(db_path or config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def session(db_path=None):
    conn = connect(db_path)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(db_path=None):
    """Create tables, seed the authorized registry, scenarios and default config."""
    from simulator.legitimate import LegitimateNetwork
    from simulator.scenarios import SCENARIOS

    path = db_path or config.DB_PATH
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with session(path) as conn:
        with open(SCHEMA_PATH, encoding="utf-8") as fh:
            conn.executescript(fh.read())

        net = LegitimateNetwork()
        conn.execute("DELETE FROM authorized_plmns")
        conn.execute("DELETE FROM authorized_cells")
        for p in net.authorized_plmns():
            conn.execute("INSERT INTO authorized_plmns VALUES (?,?,?)", (p["plmn"], p["operator"], p["role"]))
        for c in net.registry_records():
            conn.execute(
                """INSERT INTO authorized_cells (nci, plmn, gnb_id, name, pci, tac, arfcn, band, x_km, y_km,
                   tx_power_dbm, max_range_km, reselection_priority)
                   VALUES (:nci,:plmn,:gnb_id,:name,:pci,:tac,:arfcn,:band,:x_km,:y_km,
                   :tx_power_dbm,:max_range_km,:reselection_priority)""", c)

        for key, sc in SCENARIOS.items():
            params = {k: v for k, v in sc.items() if k not in ("name", "description", "expected")}
            conn.execute(
                "INSERT OR REPLACE INTO scenarios (key, name, description, expected, params_json) VALUES (?,?,?,?,?)",
                (key, sc["name"], sc["description"], sc["expected"], json.dumps(params)))

        if conn.execute("SELECT 1 FROM config WHERE key='detection'").fetchone() is None:
            conn.execute("INSERT INTO config VALUES ('detection', ?)", (json.dumps(config.DEFAULT_DETECTION_CONFIG),))


def get_detection_config(conn):
    row = conn.execute("SELECT value_json FROM config WHERE key='detection'").fetchone()
    stored = json.loads(row["value_json"]) if row else {}
    return merge_config(config.DEFAULT_DETECTION_CONFIG, stored)


def set_detection_config(conn, cfg):
    conn.execute("INSERT OR REPLACE INTO config VALUES ('detection', ?)", (json.dumps(cfg),))


def merge_config(defaults, override):
    """Deep-merge override onto defaults (unknown keys are ignored)."""
    out = {}
    for k, v in defaults.items():
        if isinstance(v, dict):
            out[k] = merge_config(v, override.get(k, {}) if isinstance(override.get(k), dict) else {})
        else:
            out[k] = override.get(k, v)
    return out


def load_registry(conn):
    plmns = {r["plmn"]: dict(r) for r in conn.execute("SELECT * FROM authorized_plmns")}
    cells = {(r["plmn"], r["nci"]): dict(r) for r in conn.execute("SELECT * FROM authorized_cells")}
    return {"plmns": plmns, "cells": cells}


def reset_runs(conn):
    for t in ("alerts", "detection_results", "ue_observations", "base_stations", "runs"):
        conn.execute(f"DELETE FROM {t}")
    conn.execute("DELETE FROM sqlite_sequence")
