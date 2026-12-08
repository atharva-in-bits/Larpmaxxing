"""Module 4 - Detection engine.

Observation level:   score = min(100, sum of weights of fired indicators)
                     class = classify(score, #distinct categories)
Cell level:          observations are grouped by broadcast fingerprint
                     (PLMN, NCI, PCI, TAC, ARFCN). The cell score is the k-th
                     highest per-UE maximum score (k = min_ue_corroboration),
                     so one UE alone cannot raise a full-strength cell alert.
"""
import time
from collections import defaultdict

from detection.classifier import NORMAL, classify
from detection.rules import RULES

# Fields that carry ground truth; the engine must never read them.
HIDDEN_FIELDS = ("label", "source_uid")


def fingerprint(obs):
    return f"{obs['plmn']}|{obs['nci']}|{obs['pci']}|{obs['tac']}|{obs['arfcn']}"


class DetectionEngine:
    def __init__(self, registry, cfg):
        self.registry = registry
        self.cfg = cfg

    def analyze(self, observation):
        t0 = time.perf_counter()
        obs = {k: v for k, v in observation.items() if k not in HIDDEN_FIELDS}
        indicators = []
        for rule in RULES:
            indicators.extend(rule(obs, self.registry, self.cfg))
        score = min(100.0, float(sum(i["weight"] for i in indicators)))
        categories = sorted({i["category"] for i in indicators if i["weight"] > 0})
        cls = classify(score, len(categories), self.cfg["thresholds"])
        exec_us = (time.perf_counter() - t0) * 1e6
        return {"score": score, "classification": cls, "indicators": indicators,
                "categories": categories, "n_categories": len(categories), "exec_us": exec_us}

    def analyze_batch(self, observations):
        t0 = time.perf_counter()
        results = [self.analyze(o) for o in observations]
        total_ms = (time.perf_counter() - t0) * 1000
        return results, total_ms

    def aggregate_cells(self, observations, results):
        """Group observations per broadcast fingerprint and produce cell verdicts."""
        k = self.cfg["thresholds"]["min_ue_corroboration"]
        groups = defaultdict(list)
        for o, r in zip(observations, results):
            groups[fingerprint(o)].append((o, r))

        cells = []
        for fp, items in groups.items():
            per_ue = defaultdict(float)
            cat_ues = defaultdict(set)
            rule_info = {}
            for o, r in items:
                per_ue[o["ue_id"]] = max(per_ue[o["ue_id"]], r["score"])
                for ind in r["indicators"]:
                    cat_ues[ind["category"]].add(o["ue_id"])
                    ri = rule_info.setdefault(ind["rule"], {"rule": ind["rule"], "category": ind["category"],
                                                            "weight": ind["weight"], "detail": ind["detail"],
                                                            "count": 0})
                    ri["count"] += 1
            ranked = sorted(per_ue.values(), reverse=True)
            n_ues = len(ranked)
            cell_score = ranked[k - 1] if n_ues >= k else ranked[0] * n_ues / k
            need = min(k, n_ues)
            categories = sorted(c for c, ues in cat_ues.items() if len(ues) >= need)
            cls = classify(cell_score, len(categories), self.cfg["thresholds"])
            o0 = items[0][0]
            cells.append({
                "fingerprint": fp, "plmn": o0["plmn"], "nci": o0["nci"], "pci": o0["pci"],
                "tac": o0["tac"], "arfcn": o0["arfcn"], "score": round(cell_score, 1),
                "classification": cls, "ue_count": n_ues, "obs_count": len(items),
                "categories": categories,
                "indicators": sorted(rule_info.values(), key=lambda x: -x["count"]),
                "first_step": min(o["step"] for o, _ in items),
                "last_step": max(o["step"] for o, _ in items),
                "label": max(o.get("label", 0) for o, _ in items),   # for evaluation display only
                "is_alert": cls != NORMAL,
            })
        cells.sort(key=lambda c: -c["score"])
        return cells
