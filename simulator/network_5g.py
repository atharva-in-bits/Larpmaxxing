"""5G Network Architecture & Live Simulation Engine.

Models a 5G Standalone (SA) network on the backend for the live city simulation:
  - 5G Core (5GC) Network Functions: AMF, AUSF, UDM, SMF, UPF, NWDAF (RBS Detector)
  - Connected gNBs (built from the authorized cell registry) with N2 (AMF), N3 (UPF),
    and Xn (inter-gNB) interfaces
  - Optional Rogue gNB (Fake Base Station) executing IMSI catching, 2G/3G downgrade,
    Man-in-the-Middle (N1/N2 relay with null ciphering), or DoS (#7 permanent reject)
  - 10 UEs (P1..P10) with mobility, 3GPP TR 38.901 path loss + shadowing, cell
    reselection with hysteresis & priority, 5G-AKA authentication, and NAS/RRC flows

Everything is software-simulated (no real radio hardware or real network).
"""
from __future__ import annotations

import hashlib
import math
import random
import threading
import time
from dataclasses import dataclass, field

import config
from common.radio import distance_km, path_loss_db
from detection.engine import DetectionEngine, fingerprint

AREA_W, AREA_H = config.AREA_KM
HOME_PLMN = config.HOME_PLMN
PARTNER_PLMN = config.ROAMING_PLMN
PRIORITY_DB = 3.0
HYSTERESIS_DB = 4.0
FLOOR_DBM = config.DETECTION_FLOOR_DBM
REPORT_EVERY = 1.4
WINDOW_S = 40.0
N_PHONES = 10
BAR_SECONDS = 25.0


def _clock(t: float) -> str:
    return f"{int(t // 60)}:{int(t % 60):02d}"


def _power_word(b: float) -> str:
    if b <= 5:
        return "Normal"
    if b <= 15:
        return "Strong"
    if b <= 25:
        return "Very strong"
    return "Extreme"


ATTACK_META = {
    "imsi": {"name": "IMSI catcher", "lure": "steal phone identities"},
    "downgrade": {"name": "Downgrade attack", "lure": "push phones to 2G"},
    "mitm": {"name": "Man-in-the-middle", "lure": "relay and read traffic"},
    "dos": {"name": "Denial of service", "lure": "lock phones out of 5G"},
}


# ---------------------------------------------------------------------------
# 5G Core (5GC) Network Functions
# ---------------------------------------------------------------------------
class UDM:
    """Unified Data Management: subscriber SUPI/key store and SUCI de-concealment."""

    def __init__(self, rng: random.Random):
        self.subscribers: dict[str, dict] = {}
        for i in range(1, N_PHONES + 1):
            ue_id = f"P{i}"
            supi = f"imsi-00101{i:010d}"
            key_hex = hashlib.sha256(f"sim-k-{supi}".encode()).hexdigest()[:32]
            self.subscribers[ue_id] = {
                "ue_id": ue_id,
                "supi": supi,
                "home_plmn": HOME_PLMN,
                "k_hash": key_hex,
                "suci_scheme": "Profile-A (ECIES)",
            }
        self.deconceal_count = 0

    def deconceal_suci(self, ue_id: str) -> str:
        self.deconceal_count += 1
        return self.subscribers[ue_id]["supi"]


class AUSF:
    """Authentication Server Function: 5G-AKA vector generation & verification (N12)."""

    def __init__(self, udm: UDM):
        self.udm = udm
        self.auth_success_count = 0
        self.auth_failure_count = 0
        self._pending_vectors: dict[str, str] = {}

    def request_auth_vector(self, ue_id: str, serving_plmn: str) -> dict:
        sub = self.udm.subscribers[ue_id]
        token = hashlib.sha256(f"{sub['k_hash']}:{serving_plmn}".encode()).hexdigest()[:16]
        self._pending_vectors[ue_id] = token
        return {"rand": token[:8], "autn": token[8:], "xres_star": token}

    def verify_res(self, ue_id: str, res_star: str | None) -> bool:
        expected = self._pending_vectors.pop(ue_id, None)
        if expected and res_star == expected:
            self.auth_success_count += 1
            return True
        self.auth_failure_count += 1
        return False


class SMF:
    """Session Management Function: PDU session lifecycle (N11/N4)."""

    def __init__(self):
        self.pdu_sessions: dict[str, dict] = {}
        self._next_teid = 1000

    def establish_session(self, ue_id: str, gnb_id: int) -> dict:
        self._next_teid += 1
        sess = {
            "pdu_session_id": 1,
            "ue_id": ue_id,
            "gnb_id": gnb_id,
            "dnn": "internet",
            "sst": 1,
            "upf_teid": self._next_teid,
            "state": "ACTIVE",
        }
        self.pdu_sessions[ue_id] = sess
        return sess

    def release_session(self, ue_id: str) -> None:
        self.pdu_sessions.pop(ue_id, None)


class UPF:
    """User Plane Function: N3 GTP-U tunnels from gNBs and N6 data forwarding."""

    def __init__(self):
        self.n3_tunnels: dict[int, dict] = {}
        self.total_packets = 0

    def register_gnb_tunnel(self, gnb_id: int, cell_name: str) -> None:
        self.n3_tunnels[gnb_id] = {"gnb_id": gnb_id, "cell_name": cell_name, "state": "UP", "packets": 0}

    def forward_uplink(self, gnb_id: int, packets: int = 1) -> None:
        self.total_packets += packets
        if gnb_id in self.n3_tunnels:
            self.n3_tunnels[gnb_id]["packets"] += packets


class AMF:
    """Access & Mobility Management Function: N1 (NAS) + N2 (NGAP) + barring."""

    def __init__(self, ausf: AUSF, udm: UDM, smf: SMF, upf: UPF):
        self.ausf = ausf
        self.udm = udm
        self.smf = smf
        self.upf = upf
        self.connected_gnbs: dict[str, GNBNode] = {}
        self.ue_contexts: dict[str, dict] = {}
        self.barred_fingerprints: set[str] = set()
        self.n2_signaling_count = 0

    def connect_gnb(self, gnb: GNBNode) -> None:
        self.connected_gnbs[gnb.key] = gnb
        gnb.n2_state = "UP"
        gnb.n3_state = "UP"
        self.upf.register_gnb_tunnel(gnb.gnb_id, gnb.name)

    def handle_registration(self, ue_id: str, gnb: GNBNode, suci_concealed: bool) -> dict:
        self.n2_signaling_count += 1
        supi = self.udm.deconceal_suci(ue_id) if suci_concealed else self.udm.subscribers[ue_id]["supi"]
        vec = self.ausf.request_auth_vector(ue_id, gnb.plmn)
        ok = self.ausf.verify_res(ue_id, vec["xres_star"])
        pdu = self.smf.establish_session(ue_id, gnb.gnb_id) if ok else None
        self.ue_contexts[ue_id] = {
            "ue_id": ue_id,
            "supi": supi,
            "state": "5GMM-REGISTERED" if ok else "5GMM-DEREGISTERED",
            "serving_gnb": gnb.key,
            "cipher_alg": "NEA2",
            "integrity_alg": "NIA2",
            "pdu_teid": pdu["upf_teid"] if pdu else None,
        }
        return {"ok": ok, "pdu": pdu}

    def mark_ue_detached(self, ue_id: str, state: str = "5GMM-DEREGISTERED") -> None:
        self.smf.release_session(ue_id)
        if ue_id in self.ue_contexts:
            self.ue_contexts[ue_id]["state"] = state
            self.ue_contexts[ue_id]["serving_gnb"] = None

    def update_barred_cells(self, flagged_cells: list[dict]) -> None:
        self.barred_fingerprints = {c["fingerprint"] for c in flagged_cells if c.get("is_alert")}


# ---------------------------------------------------------------------------
# Radio Access Network (gNBs & Rogue gNB)
# ---------------------------------------------------------------------------
@dataclass
class GNBNode:
    key: str
    name: str
    short: str
    partner: bool
    plmn: str
    nci: int
    pci: int
    tac: int
    arfcn: int
    x: float
    y: float
    tx: float
    prio: int
    gnb_id: int = 0
    cell_local_id: int = 0
    fake: bool = False
    n2_state: str = "UP"
    n3_state: str = "UP"
    xn_neighbors: list[str] = field(default_factory=list)

    def __post_init__(self):
        self.gnb_id = self.nci >> 14
        self.cell_local_id = self.nci & 0x3FFF

    @property
    def fingerprint(self) -> str:
        return fingerprint({
            "plmn": self.plmn, "nci": self.nci, "pci": self.pci,
            "tac": self.tac, "arfcn": self.arfcn,
        })

    def to_dict(self, attached_ues: int = 0) -> dict:
        return {
            "key": self.key,
            "name": self.name,
            "short": self.short,
            "partner": self.partner,
            "plmn": self.plmn,
            "nci": self.nci,
            "pci": self.pci,
            "tac": self.tac,
            "arfcn": self.arfcn,
            "x": self.x,
            "y": self.y,
            "tx": self.tx,
            "prio": self.prio,
            "gnb_id": self.gnb_id,
            "cell_local_id": self.cell_local_id,
            "n2_state": self.n2_state,
            "n3_state": self.n3_state,
            "xn_neighbors": len(self.xn_neighbors),
            "attached_ues": attached_ues,
        }


@dataclass
class RogueGNB:
    attack: str
    clone_key: str | None
    clone_short: str | None
    x: float
    y: float
    boost: float
    since: float
    plmn: str
    nci: int
    pci: int
    tac: int
    arfcn: int
    prio: int = 5
    key: str = "FAKE"
    short: str = "Fake cell"
    fake: bool = True
    relay: bool = False
    gnb_id: int = 0x3ABCD

    @property
    def tx_power(self) -> float:
        return 24.0 + self.boost

    @property
    def fingerprint(self) -> str:
        return fingerprint({
            "plmn": self.plmn, "nci": self.nci, "pci": self.pci,
            "tac": self.tac, "arfcn": self.arfcn,
        })

    def to_dict(self) -> dict:
        return {
            "fake": True,
            "key": self.key,
            "short": self.short,
            "attack": self.attack,
            "clone": {"key": self.clone_key, "short": self.clone_short} if self.clone_key else None,
            "x": round(self.x, 3),
            "y": round(self.y, 3),
            "boost": self.boost,
            "relay": self.relay,
            "since": round(self.since, 2),
            "plmn": self.plmn,
            "nci": self.nci,
            "pci": self.pci,
            "tac": self.tac,
            "arfcn": self.arfcn,
            "prio": self.prio,
            "fingerprint": self.fingerprint,
            "n2_state": "RELAY" if self.relay else "DISCONNECTED",
            "n3_state": "DISCONNECTED",
        }


# ---------------------------------------------------------------------------
# User Equipment (UE)
# ---------------------------------------------------------------------------
@dataclass
class UEEntity:
    id: str
    n: int
    x: float
    y: float
    wx: float
    wy: float
    speed: float
    serving_key: str | None = None
    serving_fake: bool = False
    state: str = "normal"  # normal | fake | mitm | down | off
    until: float = 0.0
    busy: bool = False
    session: int = 0
    bar_until: float = 0.0
    next_report: float = 0.5
    shadow: dict[str, float] = field(default_factory=dict)
    flow: list[dict] = field(default_factory=list)

    def to_dict(self, serving_short: str | None = None) -> dict:
        return {
            "id": self.id,
            "n": self.n,
            "x": round(self.x, 3),
            "y": round(self.y, 3),
            "serving_key": self.serving_key,
            "serving_fake": self.serving_fake,
            "serving_short": serving_short,
            "state": self.state,
            "busy": self.busy,
            "flow": self.flow[-14:],
        }


# ---------------------------------------------------------------------------
# Live 5G Simulation Orchestrator
# ---------------------------------------------------------------------------
class Live5GSimulation:
    """Backend-driven 5G network simulation with connected gNBs, 5GC NFs, and UEs."""

    def __init__(self, registry: dict, det_config: dict, seed: int | None = None):
        self.rng = random.Random(seed if seed is not None else int(time.time() * 1000) & 0xFFFFFFFF)
        self.registry = registry
        self.det_config = det_config
        self.engine = DetectionEngine(registry, det_config)

        # 5G Core Network Functions
        self.udm = UDM(self.rng)
        self.ausf = AUSF(self.udm)
        self.smf = SMF()
        self.upf = UPF()
        self.amf = AMF(self.ausf, self.udm, self.smf, self.upf)

        # Build connected gNBs from the authorized registry
        self.cells: list[GNBNode] = []
        self.cells_by_key: dict[str, GNBNode] = {}
        for i, c in enumerate(registry["cells"].values()):
            key = f"{c['plmn']}|{c['nci']}"
            partner = c["plmn"] != HOME_PLMN
            short = f"Cell {i + 1:02d}" if not partner else f"Partner {c['name'][-1]}"
            gnb = GNBNode(
                key=key, name=c["name"], short=short, partner=partner,
                plmn=c["plmn"], nci=c["nci"], pci=c["pci"], tac=c["tac"],
                arfcn=c["arfcn"], x=c["x_km"], y=c["y_km"],
                tx=c["tx_power_dbm"], prio=c["reselection_priority"],
            )
            self.cells.append(gnb)
            self.cells_by_key[key] = gnb
            self.amf.connect_gnb(gnb)

        # Wire Xn interfaces between neighboring gNBs (< 4.5 km apart)
        for a in self.cells:
            for b in self.cells:
                if a.key != b.key and distance_km(a.x, a.y, b.x, b.y) <= config.MAX_CELL_RANGE_KM:
                    a.xn_neighbors.append(b.key)

        self.t = 0.0
        self.fake: RogueGNB | None = None
        self.defences = {"suci": True, "block2g": True, "detect": True}
        self.timers: list[tuple[float, int, callable]] = []
        self._timer_seq = 0
        self.obs: list[dict] = []
        self.verdict: dict | None = None
        self._last_analyze_t = -999.0
        self._detector_error = False
        self.logs: list[dict] = []
        self._log_seq = 0
        self.particles: list[dict] = []
        self._particle_seq = 0
        self.stats = self._new_stats()

        # Initialize 10 UEs
        self.phones: list[UEEntity] = []
        self.phones_by_id: dict[str, UEEntity] = {}
        for i in range(1, N_PHONES + 1):
            ph = UEEntity(
                id=f"P{i}", n=i,
                x=self.rng.uniform(0.6, AREA_W - 0.6),
                y=self.rng.uniform(0.6, AREA_H - 0.6),
                wx=self.rng.uniform(0.5, AREA_W - 0.5),
                wy=self.rng.uniform(0.5, AREA_H - 0.5),
                speed=self.rng.uniform(0.05, 0.09),
                next_report=self.rng.uniform(0.2, REPORT_EVERY),
            )
            for c in self.cells:
                ph.shadow[c.key] = self.rng.gauss(0.0, 3.0)
            self.phones.append(ph)
            self.phones_by_id[ph.id] = ph

        self._log("legit", "Ten phones switched on and connected to the real network.")

    @staticmethod
    def _new_stats() -> dict:
        return {
            "lured": set(), "captured": set(), "protectedId": set(),
            "downgraded": set(), "refused2g": set(), "intercepted": set(),
            "dos": set(), "authRejects": set(), "blocked": False,
        }

    def _stats_dict(self) -> dict:
        return {k: (sorted(v) if isinstance(v, set) else v) for k, v in self.stats.items()}

    def _log(self, kind: str, text: str) -> None:
        self._log_seq += 1
        self.logs.append({"seq": self._log_seq, "t": round(self.t, 2), "kind": kind, "text": text})
        if len(self.logs) > 200:
            self.logs = self.logs[-200:]

    def _pulse(self, ph: UEEntity, st_key: str, st_x: float, st_y: float, kind: str) -> None:
        self._particle_seq += 1
        self.particles.append({
            "seq": self._particle_seq,
            "ph_id": ph.id, "st_key": st_key,
            "st_x": st_x, "st_y": st_y,
            "kind": kind, "t0": round(self.t, 3), "dur": 0.6,
        })
        if len(self.particles) > 120:
            self.particles = self.particles[-120:]

    def _flow(self, ph: UEEntity, kind: str, direction: str, text: str) -> None:
        ph.flow.append({"t": round(self.t, 2), "kind": kind, "dir": direction, "text": text})
        if len(ph.flow) > 30:
            ph.flow = ph.flow[-30:]
        if ph.serving_key:
            if ph.serving_fake and self.fake:
                self._pulse(ph, "FAKE", self.fake.x, self.fake.y, kind)
            elif ph.serving_key in self.cells_by_key:
                st = self.cells_by_key[ph.serving_key]
                self._pulse(ph, st.key, st.x, st.y, kind)

    def _schedule(self, ph: UEEntity, steps: list[callable], gap: float = 0.7) -> None:
        ph.session += 1
        session = ph.session
        ph.busy = True
        for i, fn in enumerate(steps):
            def _wrapped(f=fn, s=session, p=ph):
                if p.session == s:
                    f()
            self._timer_seq += 1
            self.timers.append((self.t + gap * (i + 1), self._timer_seq, _wrapped))

        def _done(s=session, p=ph):
            if p.session == s:
                p.busy = False
        self._timer_seq += 1
        self.timers.append((self.t + gap * (len(steps) + 1), self._timer_seq, _done))

    # ------------------------------------------------------------- controls
    def set_defences(self, suci: bool | None = None, block2g: bool | None = None, detect: bool | None = None) -> None:
        msgs = []
        if suci is not None and suci != self.defences["suci"]:
            self.defences["suci"] = bool(suci)
            msgs.append(("defense" if suci else "info",
                         "SUCI concealment switched on: phones now hide their permanent ID."
                         if suci else "SUCI concealment switched off: phones will reveal their ID if asked."))
        if block2g is not None and block2g != self.defences["block2g"]:
            self.defences["block2g"] = bool(block2g)
            msgs.append(("defense" if block2g else "info",
                         "2G/3G fallback blocked."
                         if block2g else "2G/3G fallback allowed: phones can be pushed to old networks."))
        if detect is not None and detect != self.defences["detect"]:
            self.defences["detect"] = bool(detect)
            if not self.defences["detect"]:
                self.verdict = None
                self.amf.barred_fingerprints.clear()
            msgs.append(("defense" if detect else "info",
                         "Fake cell detection switched on." if detect else "Fake cell detection switched off."))
        for kind, text in msgs:
            self._log(kind, text)

    def launch_fake(self, attack: str = "imsi", clone: bool = True, boost: float = 25.0) -> dict:
        if attack not in ATTACK_META:
            attack = "imsi"
        home_cells = [c for c in self.cells if not c.partner]
        near = min(home_cells, key=lambda c: distance_km(c.x, c.y, AREA_W / 2.0, AREA_H / 2.0))
        pos_x = min(AREA_W - 0.5, near.x + 1.1)
        pos_y = min(AREA_H - 0.5, near.y + 0.8)
        copied = min(home_cells, key=lambda c: distance_km(c.x, c.y, pos_x, pos_y))

        self.fake = RogueGNB(
            attack=attack,
            clone_key=copied.key if clone else None,
            clone_short=copied.short if clone else None,
            x=pos_x, y=pos_y, boost=float(boost), since=self.t,
            plmn=HOME_PLMN,
            nci=copied.nci if clone else (0x3ABCD * 16384 + 9),
            pci=copied.pci if clone else 917,
            tac=copied.tac, arfcn=copied.arfcn, prio=5,
        )
        for ph in self.phones:
            ph.shadow["FAKE"] = self.rng.gauss(0.0, 3.0)
        self.stats = self._new_stats()
        self._log("attack", (
            f"A fake base station switched on next to {copied.short}, copying its ID and transmitting at {_power_word(self.fake.boost).lower()} power. Goal: {ATTACK_META[attack]['lure']}."
            if clone else
            f"A fake base station switched on with a made-up cell ID, transmitting at {_power_word(self.fake.boost).lower()} power. Goal: {ATTACK_META[attack]['lure']}."
        ))
        return self.fake.to_dict()

    def remove_fake(self) -> None:
        if not self.fake:
            return
        self.fake = None
        for ph in self.phones:
            if ph.serving_fake:
                ph.serving_key = None
                ph.serving_fake = False
                ph.busy = False
                ph.session += 1
                if ph.state not in ("down", "off"):
                    ph.state = "normal"
                self.amf.mark_ue_detached(ph.id)
        self._log("info", "The fake base station switched off.")

    def update_fake(self, x: float | None = None, y: float | None = None, boost: float | None = None, moved: bool = False) -> None:
        if not self.fake:
            return
        if x is not None:
            self.fake.x = max(0.2, min(AREA_W - 0.2, float(x)))
        if y is not None:
            self.fake.y = max(0.5, min(AREA_H - 0.2, float(y)))
        if boost is not None:
            self.fake.boost = max(0.0, min(35.0, float(boost)))
        if moved:
            suffix = f"; it still claims to be {self.fake.clone_short}" if self.fake.clone_short else ""
            self._log("info", f"The fake base station was moved{suffix}.")

    # --------------------------------------------------------------- radio/5G
    def _fake_blocked(self) -> bool:
        return bool(self.fake and self.defences["detect"] and self.verdict and self.verdict.get("fakeFlagged"))

    def _measure(self, ph: UEEntity) -> list[dict]:
        stations: list[GNBNode | RogueGNB] = list(self.cells)
        if self.fake:
            stations.append(self.fake)
        out = []
        for st in stations:
            tx = st.tx_power if st.fake else st.tx
            d = distance_km(ph.x, ph.y, st.x, st.y)
            rsrp = tx - path_loss_db(d) + ph.shadow.get(st.key, 0.0) + self.rng.gauss(0.0, 1.0)
            if rsrp >= FLOOR_DBM:
                out.append({"st": st, "rsrp": rsrp, "rank": rsrp + PRIORITY_DB * st.prio})
        return out

    def _record_obs(self, ph: UEEntity, m: dict, event: str, **extra) -> None:
        st = m["st"]
        rec = {
            "_t": self.t,
            "step": int(self.t),
            "ue_id": ph.id,
            "ue_x_km": round(ph.x, 3),
            "ue_y_km": round(ph.y, 3),
            "event": event,
            "plmn": st.plmn,
            "nci": st.nci,
            "pci": st.pci,
            "tac": st.tac,
            "arfcn": st.arfcn,
            "rsrp_dbm": round(m["rsrp"], 1),
            "reselection_priority": st.prio,
            "auth_result": "not_attempted",
            "cipher_alg": None,
            "integrity_alg": None,
            "identity_request": "none",
            "reject_cause": None,
            "redirect_rat": None,
            "emergency": 0,
        }
        rec.update(extra)
        self.obs.append(rec)

    def _phone_report(self, ph: UEEntity) -> None:
        if ph.state in ("down", "off"):
            if self.t < ph.until:
                return
            was = ph.state
            ph.state = "normal"
            ph.serving_key = None
            ph.serving_fake = False
            self._log("defense", f"Phone {ph.n} came back to 5G from 2G." if was == "down"
                      else f"Phone {ph.n}'s lock-out timer ran out; it is looking for 5G again.")
        if ph.busy:
            return

        meas = self._measure(ph)
        if not meas:
            return
        blocked = self._fake_blocked()
        usable = [
            m for m in meas
            if m["st"].plmn in (HOME_PLMN, PARTNER_PLMN)
            and not (m["st"].fake and (blocked or self.t < ph.bar_until))
        ]
        best = max(usable, key=lambda m: m["rank"], default=None)
        cur = next((m for m in meas if (m["st"].fake and ph.serving_fake) or (not m["st"].fake and not ph.serving_fake and m["st"].key == ph.serving_key)), None)
        cur_usable = cur in usable if cur else False

        if best and (not cur_usable or best["rank"] > cur["rank"] + HYSTERESIS_DB):
            if cur and cur["st"].fake and not cur_usable:
                self._log("defense", f"The network told Phone {ph.n} to stay away from the flagged fake cell; it moved to {best['st'].short}.")
                self.stats["blocked"] = True
            if best["st"].fake:
                self._attack_flow(ph, best)
            else:
                self._legit_attach(ph, best)
        elif cur:
            self._record_obs(ph, cur, "camp")
            if not cur["st"].fake:
                self.upf.forward_uplink(cur["st"].gnb_id, packets=1)

        others = sorted((m for m in meas if not cur or m["st"] is not cur["st"]), key=lambda m: m["rsrp"], reverse=True)
        if others and self.rng.random() < 0.7:
            self._record_obs(ph, others[0], "measurement")

    def _legit_attach(self, ph: UEEntity, m: dict) -> None:
        was_fake = ph.serving_fake
        st: GNBNode = m["st"]
        ph.serving_key = st.key
        ph.serving_fake = False
        ph.state = "normal"
        ph.session += 1
        ph.busy = False
        c = st.short
        if was_fake:
            self._log("defense", f"Phone {ph.n} is back on {c} (real cell).")
        self._flow(ph, "legit", f"Phone → {c}", "Registration request, identity encrypted as SUCI")

        def _auth_req():
            self._flow(ph, "legit", f"{c} → Phone", "Authentication request")

        def _auth_chk():
            self.amf.handle_registration(ph.id, st, self.defences["suci"])
            self._flow(ph, "legit", "Phone", "Check passed: the network proved it knows the SIM key")

        def _sec_mode():
            self._flow(ph, "legit", f"{c} → Phone", "Security mode: encryption and integrity on (NEA2/NIA2)")

        def _reg_acc():
            self._flow(ph, "legit", f"{c} → Phone", "Registration accepted")
            self._record_obs(ph, m, "attach", auth_result="success", cipher_alg="NEA2", integrity_alg="NIA2")
            self.upf.forward_uplink(st.gnb_id, packets=2)

        self._schedule(ph, [_auth_req, _auth_chk, _sec_mode, _reg_acc], gap=0.35)

    def _attack_flow(self, ph: UEEntity, m: dict) -> None:
        f = self.fake
        if not f:
            return
        d = self.defences
        ph.serving_key = "FAKE"
        ph.serving_fake = True
        ph.state = "fake"
        self.stats["lured"].add(ph.id)
        self._log("attack", (
            f"Phone {ph.n} switched to the fake cell. It looks like {f.clone_short} but is much stronger."
            if f.clone_short else
            f"Phone {ph.n} switched to the fake cell because it had the strongest signal."
        ))
        self._flow(ph, "attack", "Phone → Fake cell", "Connects and sends a registration request")

        def ask_id():
            self._flow(ph, "attack", "Fake cell → Phone", "Identity request: send your permanent ID unencrypted")

        def answer_id():
            if d["suci"]:
                self._flow(ph, "defense", "Phone → Fake cell", "Sends only the encrypted SUCI, so the fake learns nothing useful")
                self.stats["protectedId"].add(ph.id)
                self._log("defense", f"SUCI concealment kept Phone {ph.n}'s identity hidden from the fake cell.")
            else:
                self._flow(ph, "attack", "Phone → Fake cell", "Sends its permanent ID (SUPI/IMSI) in clear. Captured!")
                self.stats["captured"].add(ph.id)
                self._log("attack", f"The fake cell captured Phone {ph.n}'s permanent identity (SUCI concealment is off).")

        def leave(why: str):
            ph.bar_until = self.t + BAR_SECONDS
            ph.serving_key = None
            ph.serving_fake = False
            ph.state = "normal"
            ph.busy = False
            ph.session += 1
            self.amf.mark_ue_detached(ph.id)
            if why:
                self._log("defense", why)

        if f.attack == "imsi":
            def forged_auth():
                self._flow(ph, "attack", "Fake cell → Phone", "Authentication request (forged: the fake doesn't have the SIM key)")

            def fail_auth():
                self._flow(ph, "defense", "Phone", "Authentication failed: the network couldn't prove it knows the SIM key. Leaving this cell.")
                self._record_obs(ph, m, "attach", identity_request="supi_cleartext", auth_result="mac_failure")
                self.ausf.auth_failure_count += 1
                self.stats["authRejects"].add(ph.id)
                leave(f"Phone {ph.n} rejected the fake cell after its authentication check failed.")

            self._schedule(ph, [ask_id, answer_id, forged_auth, fail_auth])

        elif f.attack == "downgrade":
            def redirect_2g():
                self._flow(ph, "attack", "Fake cell → Phone", "Release: move to 2G (GSM) now")

            def handle_2g():
                self._record_obs(ph, m, "attach", identity_request="supi_cleartext", redirect_rat="GSM")
                if d["block2g"]:
                    self._flow(ph, "defense", "Phone", "Refuses: 2G/3G fallback is turned off on this phone")
                    self.stats["refused2g"].add(ph.id)
                    leave(f"Phone {ph.n} refused to drop to 2G.")
                else:
                    self._flow(ph, "attack", "Phone", "Moves to 2G. Calls and texts now use weak encryption the attacker can break.")
                    ph.state = "down"
                    ph.until = self.t + 18.0
                    ph.busy = False
                    ph.session += 1
                    self.amf.mark_ue_detached(ph.id, "5GMM-DEREGISTERED")
                    self.stats["downgraded"].add(ph.id)
                    self._log("attack", f"Phone {ph.n} was pushed down to 2G, where its calls and texts can be intercepted.")

            self._schedule(ph, [ask_id, answer_id, redirect_2g, handle_2g])

        elif f.attack == "mitm":
            def relay_start():
                if self.fake:
                    self.fake.relay = True
                self._flow(ph, "attack", "Fake cell → 5G core", "Forwards the registration to the real network, pretending to be the phone")

            def relay_auth():
                self._flow(ph, "attack", "5G core → Fake → Phone", "Real authentication request, relayed by the fake")

            def auth_ok():
                self.ausf.auth_success_count += 1
                self._flow(ph, "attack", "Phone", "Authentication passes, because the fake just relays it")

            def null_sec():
                self._flow(ph, "attack", "Fake cell → Phone", "Security mode: encryption OFF (NEA0/NIA0)")

            def mitm_done():
                self._flow(ph, "attack", "Phone", "Accepts. All its traffic now goes through the attacker.")
                self._record_obs(ph, m, "attach", auth_result="success", cipher_alg="NEA0", integrity_alg="NIA0")
                ph.state = "mitm"
                self.stats["intercepted"].add(ph.id)
                self._log("attack", f"Phone {ph.n} is now talking through the attacker (man-in-the-middle).")

            self._schedule(ph, [relay_start, relay_auth, auth_ok, null_sec, mitm_done])

        else:  # dos
            def send_reject():
                self._flow(ph, "attack", "Fake cell → Phone", "Registration rejected: '5G services not allowed' (#7)")

            def dos_done():
                self._flow(ph, "attack", "Phone", "Believes it is banned and stops using 5G")
                self._record_obs(ph, m, "attach", reject_cause=7)
                ph.state = "off"
                ph.until = self.t + 15.0
                ph.serving_key = None
                ph.serving_fake = False
                ph.busy = False
                ph.session += 1
                self.amf.mark_ue_detached(ph.id, "5GMM-DEREGISTERED")
                self.stats["dos"].add(ph.id)
                self._log("attack", f"Phone {ph.n} was locked out of 5G by a fake reject message.")

            self._schedule(ph, [send_reject, dos_done])

    # -------------------------------------------------------------- stepping
    def _run_detector(self) -> None:
        self.obs = [o for o in self.obs if self.t - o["_t"] <= WINDOW_S]
        recent = [{k: v for k, v in o.items() if k != "_t"} for o in self.obs[-500:]]
        results, _ = self.engine.analyze_batch(recent)
        cells = self.engine.aggregate_cells(recent, results)
        for c in cells:
            c.pop("label", None)
        flagged = [c for c in cells if c["is_alert"]]
        fake_fp = self.fake.fingerprint if self.fake else None
        fake_cell = next((c for c in cells if c["fingerprint"] == fake_fp), None) if fake_fp else None
        was_flagged = bool(self.verdict and self.verdict.get("fakeFlagged"))
        self.verdict = {
            "reports": len(recent),
            "flagged": flagged,
            "fakeCell": fake_cell,
            "fakeFlagged": bool(fake_cell and fake_cell["is_alert"]),
        }
        self.amf.update_barred_cells(flagged)
        if self.verdict["fakeFlagged"] and not was_flagged:
            self._log("defense", f"Detector: the fake cell is {fake_cell['classification'].lower()}. The network is warning phones to avoid it.")
            for ph in self.phones:
                if ph.serving_fake:
                    ph.busy = False

    def step(self, dt: float) -> None:
        dt = max(0.0, min(2.0, float(dt)))
        # Sub-step large dt values so timers and mobility stay accurate at 4x speed
        sub_steps = max(1, int(math.ceil(dt / 0.25)))
        sub_dt = dt / sub_steps
        for _ in range(sub_steps):
            self._step_once(sub_dt)

    def _step_once(self, dt: float) -> None:
        self.t += dt
        if len(self.obs) > 3000:
            self.obs = [o for o in self.obs if self.t - o["_t"] <= WINDOW_S]

        for ph in self.phones:
            dx = ph.wx - ph.x
            dy = ph.wy - ph.y
            d = math.hypot(dx, dy)
            if d < 0.05:
                ph.wx = self.rng.uniform(0.5, AREA_W - 0.5)
                ph.wy = self.rng.uniform(0.5, AREA_H - 0.5)
            else:
                s = min(d, ph.speed * dt)
                ph.x += (dx / d) * s
                ph.y += (dy / d) * s
            ph.next_report -= dt
            if ph.next_report <= 0:
                ph.next_report = REPORT_EVERY * self.rng.uniform(0.8, 1.2)
                self._phone_report(ph)

        self.timers.sort(key=lambda item: (item[0], item[1]))
        while self.timers and self.timers[0][0] <= self.t:
            _, _, fn = self.timers.pop(0)
            fn()

        self.particles = [p for p in self.particles if self.t - p["t0"] < p["dur"]]
        if self.fake and self.fake.relay:
            if not any(p.state == "mitm" or (p.busy and p.serving_fake) for p in self.phones):
                self.fake.relay = False

        if self.defences["detect"] and (self.t - self._last_analyze_t >= 1.2):
            self._last_analyze_t = self.t
            self._run_detector()

    # ------------------------------------------------------------ serialization
    def snapshot(self, since_log_seq: int = 0) -> dict:
        attached_counts: dict[str, int] = {}
        for ph in self.phones:
            if ph.serving_key and not ph.serving_fake:
                attached_counts[ph.serving_key] = attached_counts.get(ph.serving_key, 0) + 1

        phones_out = []
        for ph in self.phones:
            if ph.serving_fake:
                s_short = "Fake cell"
            elif ph.serving_key and ph.serving_key in self.cells_by_key:
                s_short = self.cells_by_key[ph.serving_key].short
            else:
                s_short = None
            phones_out.append(ph.to_dict(s_short))

        new_logs = [l for l in self.logs if l["seq"] > since_log_seq]
        return {
            "t": round(self.t, 3),
            "clock": _clock(self.t),
            "cells": [c.to_dict(attached_counts.get(c.key, 0)) for c in self.cells],
            "fake": self.fake.to_dict() if self.fake else None,
            "phones": phones_out,
            "stats": self._stats_dict(),
            "defences": dict(self.defences),
            "verdict": self.verdict,
            "logs": new_logs,
            "log_seq": self._log_seq,
            "particles": list(self.particles),
            "core": {
                "amf": {
                    "connected_gnbs": len(self.amf.connected_gnbs),
                    "registered_ues": sum(1 for u in self.amf.ue_contexts.values() if u["state"] == "5GMM-REGISTERED"),
                    "barred_cells": len(self.amf.barred_fingerprints),
                    "n2_signaling_count": self.amf.n2_signaling_count,
                },
                "ausf": {
                    "auth_success": self.ausf.auth_success_count,
                    "auth_failure": self.ausf.auth_failure_count,
                },
                "udm": {
                    "subscribers": len(self.udm.subscribers),
                    "suci_deconcealed": self.udm.deconceal_count,
                },
                "smf": {
                    "active_pdu_sessions": len(self.smf.pdu_sessions),
                },
                "upf": {
                    "n3_tunnels_up": len(self.upf.n3_tunnels),
                    "total_packets": self.upf.total_packets,
                },
                "nwdaf": {
                    "enabled": self.defences["detect"],
                    "window_s": WINDOW_S,
                    "buffered_reports": len(self.obs),
                },
                "ue_contexts": list(self.amf.ue_contexts.values()),
                "n3_tunnels": dict(self.upf.n3_tunnels),
            },
        }


class SimulationManager:
    """Thread-safe registry of active live 5G simulation sessions."""

    def __init__(self):
        self._lock = threading.Lock()
        self._sessions: dict[str, Live5GSimulation] = {}
        self._last_sim_id: str | None = None

    def start(self, sim_id: str, registry: dict, det_config: dict, seed: int | None = None) -> Live5GSimulation:
        sim = Live5GSimulation(registry, det_config, seed=seed)
        with self._lock:
            self._sessions[sim_id] = sim
            self._last_sim_id = sim_id
        return sim

    def get_or_create(self, sim_id: str, registry: dict, det_config: dict) -> Live5GSimulation:
        with self._lock:
            sim = self._sessions.get(sim_id)
            if sim is not None:
                self._last_sim_id = sim_id
                return sim
        return self.start(sim_id, registry, det_config)

    def get_latest(self) -> tuple[str, Live5GSimulation] | tuple[None, None]:
        with self._lock:
            if self._last_sim_id and self._last_sim_id in self._sessions:
                return self._last_sim_id, self._sessions[self._last_sim_id]
            return None, None

    def get(self, sim_id: str) -> Live5GSimulation | None:
        with self._lock:
            return self._sessions.get(sim_id)
