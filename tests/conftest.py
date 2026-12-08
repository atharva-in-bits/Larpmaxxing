import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


@pytest.fixture()
def db_path(tmp_path):
    return str(tmp_path / "test.db")


@pytest.fixture()
def conn(db_path):
    from database import db
    db.init_db(db_path)
    c = db.connect(db_path)
    yield c
    c.commit()
    c.close()


@pytest.fixture()
def client(db_path):
    from app import create_app
    app = create_app(db_path)
    app.testing = True
    return app.test_client()


@pytest.fixture()
def registry():
    from simulator.legitimate import LegitimateNetwork
    net = LegitimateNetwork()
    return {"plmns": {p["plmn"]: p for p in net.authorized_plmns()},
            "cells": {(c["plmn"], c["nci"]): c for c in net.registry_records()}}


@pytest.fixture()
def cfg():
    import copy
    import config
    return copy.deepcopy(config.DEFAULT_DETECTION_CONFIG)
