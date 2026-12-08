"""Data models used by the simulators."""
from dataclasses import asdict, dataclass, field


@dataclass
class BaseStation:
    uid: str
    name: str
    kind: str                     # 'legitimate' | 'rogue'
    plmn: str
    gnb_id: int
    nci: int                      # 36-bit NR Cell Identity = gNB ID (22 bit) << 14 | local cell ID
    pci: int                      # Physical Cell ID 0..1007
    tac: int                      # Tracking Area Code
    arfcn: int                    # NR-ARFCN
    band: str
    x_km: float
    y_km: float
    tx_power_dbm: float
    cipher_alg: str
    integrity_alg: str
    reselection_priority: int
    profile: dict = field(default_factory=dict)
    label: int = 0                # ground truth: 1 = rogue

    def to_dict(self):
        return asdict(self)


def make_nci(gnb_id, local_cell_id):
    return (gnb_id << 14) | (local_cell_id & 0x3FFF)
